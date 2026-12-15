#!/usr/bin/env python3
"""Refresh an authenticated HTTPS subscription and exercise offline cache recovery."""

import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from container_fixture import LOOPBACK, ROOT, check, port, run

DOCKER = ROOT / "packaging/docker"
STATE = "/var/lib/pathchord/ingress"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Keep fixture credentials and requests out of test logs.

    def do_GET(self):
        if self.headers.get("Authorization") != f"Bearer {self.server.token}":
            self.send_error(403)
            return
        self.server.authenticated.set()
        body = (f"proxies: [{{name: relay, type: http, server: 127.0.0.1, "
                f"port: {self.server.relay}}}]\n").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(str(self.server.server_port).encode() + b"\n")


def serve(stack, tls=None):
    server = stack.enter_context(ThreadingHTTPServer((LOOPBACK, 0), Handler))
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return server


def certificates(directory):
    issuer, leaf = directory / "issuer", directory / "server"
    run("openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:P-256", "-subj", "/CN=Fixture", "-days", "1",
        "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", issuer, "-out", directory / "ca.pem")
    run("openssl", "req", "-new", "-nodes", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:P-256", "-subj", "/CN=localhost", "-keyout", leaf, "-out", directory / "csr")
    (directory / "ext").write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
    run("openssl", "x509", "-req", "-in", directory / "csr", "-CA", directory / "ca.pem",
        "-CAkey", issuer, "-days", "1", "-extfile", directory / "ext", "-out", directory / "server.pem")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / "server.pem", leaf)
    return context


def verify_relay(proxy, relay):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        with socket.create_connection((LOOPBACK, proxy), timeout=5) as sock:
            sock.sendall(b"CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1:443\r\n\r\n")
            with sock.makefile("rb") as stream:
                if b" 200 " in stream.readline():
                    while stream.readline() not in (b"", b"\r\n"):
                        pass
                    if stream.readline().strip() == str(relay).encode():
                        return
        time.sleep(0.2)
    raise RuntimeError("expected subscription node was not selected")


def test(directory, stack):
    first, second = serve(stack), serve(stack)
    provider = serve(stack, certificates(directory))
    provider.token = uuid.uuid4().hex
    provider.authenticated = threading.Event()
    provider.relay = first.server_port
    proxy = port()
    config = directory / "config"
    config.mkdir(mode=0o755)
    os.environ["PATHCHORD_INGRESS_CONFIG"] = str(config)
    service = (DOCKER / "ingress-host/service.yaml").read_text()
    service = service.replace(":7890", f":{proxy}").replace("action: direct", "action: reject")
    service = service.replace("  dataDir:", f"  identity: {STATE}/identity.json\n  dataDir:")
    (config / "service.yaml").write_text(service + f"""---
apiVersion: pathchord.io/v1
kind: Subscription
metadata: {{name: provider}}
spec:
  source: {{type: clash, url: 'https://127.0.0.1:{provider.server_port}/nodes', credentialsRef: provider}}
  refresh: {{intervalSeconds: 3600, timeoutSeconds: 2, maxAttempts: 1, backoffSeconds: 1}}
  cache: {{path: provider.snapshot, maxAgeSeconds: 86400}}
---
apiVersion: pathchord.io/v1
kind: ProxyRule
metadata: {{name: all}}
spec: {{order: 10, catchAll: true, select: any}}
""")
    overlay = directory / "tls.json"
    overlay.write_text(json.dumps({"services": {"ingress": {
        "volumes": [f"{directory}/ca.pem:/test-ca.pem:ro"],
        "environment": {"SSL_CERT_FILE": "/test-ca.pem"},
    }}}))
    compose = ("docker", "compose", "-p", f"pc-sub-{uuid.uuid4().hex[:10]}",
               "-f", DOCKER / "compose.ingress-host.yaml", "-f", overlay)
    stack.callback(run, *compose, "down", "-v")
    once = (*compose, "run", "--rm", "-T", "--entrypoint")
    run(*once, "pathchordctl", "ingress", "keygen", "--identity-file", f"{STATE}/identity.json")
    subprocess.run([*once, "sh", "ingress", "-ec",
                    f"umask 077; cd {STATE}; mkdir -p credentials; cat > credentials/provider"],
                   text=True, input=json.dumps({"bearer_token": provider.token}), check=True, timeout=30)
    hash_files = (*compose, "exec", "-T", "ingress", "sha256sum",
                  f"{STATE}/identity.json", f"{STATE}/credentials/provider")
    for relay in (first, second):
        provider.relay = relay.server_port
        provider.authenticated.clear()
        run(*compose, "up", "-d", "--wait", "--wait-timeout", "30", "--force-recreate")
        check(provider.authenticated.wait(10), "authenticated HTTPS refresh failed")
        verify_relay(proxy, provider.relay)
        if relay is first:
            hashes = run(*hash_files)
        else:
            check(run(*hash_files) == hashes, "private state changed on refresh")
        check(provider.token not in run(*compose, "logs"), "provider token leaked")
    provider.shutdown()
    provider.server_close()
    run(*compose, "up", "-d", "--wait", "--wait-timeout", "30", "--force-recreate")
    verify_relay(proxy, second.server_port)
    check(run(*hash_files) == hashes, "offline restart replaced the identity or credentials")
    check(provider.token not in run(*compose, "logs"), "provider token leaked during failed refresh")
    print("HTTPS provider authentication, changed relay, private state and offline cache passed.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        test(Path(tmp), stack)
