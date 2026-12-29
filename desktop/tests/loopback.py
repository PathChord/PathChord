"""Exercise the desktop Rust bridge with a real loopback Egress and printable invitation.

Pass a compiled pathchord-desktop test executable. PATHCHORD_TEST_BIN_DIR must
contain both daemons and pathchordctl. Requires Linux script(1) and openssl.
"""

import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib


def png(matrix):
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))
    rows = matrix.splitlines()
    side = len(rows) * 6
    assert rows and all(len(row) == len(rows) * 2 and set(row) <= {32, 35} for row in rows)
    pixels = b"".join((b"\0" + b"".join(bytes([0 if c == 35 else 255]) * 3 for c in row)) * 6
                      for row in rows)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(pixels)) + chunk(b"IEND", b""))


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def server_context(directory):
    # Trust only the temporary CA. The server presents a distinct IP-bound leaf.
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=directory, check=True, stderr=subprocess.DEVNULL)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", "ca.key", "-out", "ca.crt", "-subj", "/CN=PathChord loopback test CA",
            "-addext", "subjectKeyIdentifier=hash",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "tls.key",
            "-out", "tls.csr", "-subj", "/CN=127.0.0.1")
    (directory / "tls.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n"
        "authorityKeyIdentifier=keyid:always\n"
    )
    openssl("x509", "-req", "-in", "tls.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "1", "-extfile", "tls.ext", "-out", "tls.crt")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(directory / "tls.crt", directory / "tls.key")
    return tls


class Exchange(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path not in ("/api/v1/pairing/submit", "/api/v1/pairing/receipt"):
            self.send_error(404)
            return
        length = int(self.headers["Content-Length"])
        assert 0 < length <= 16384 and not self.headers.get("Authorization")
        upstream = http.client.HTTPConnection("127.0.0.1", self.server.gateway, timeout=10)
        try:
            upstream.request("POST", self.path, self.rfile.read(length), {"Content-Type": "application/json"})
            response = upstream.getresponse()
            body = response.read()
            self.send_response(response.status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        finally:
            upstream.close()


def main():
    test = Path(sys.argv[1]).resolve()
    binaries = Path(os.environ["PATHCHORD_TEST_BIN_DIR"]).resolve()
    with tempfile.TemporaryDirectory() as tmp, http.server.HTTPServer(("127.0.0.1", 0), Exchange) as proxy:
        proxy.gateway = port()
        data = port()
        origin = f"https://127.0.0.1:{proxy.server_port}"
        admin = secrets.token_hex(32)
        directory = Path(tmp)
        (directory / "bearer").write_text(admin)
        (directory / "bearer").chmod(0o600)
        tls = server_context(directory)
        proxy.socket = tls.wrap_socket(proxy.socket, server_side=True)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        env = dict(os.environ, HOME=tmp, XDG_RUNTIME_DIR=tmp, PATHCHORD_TEST_BIN_DIR=str(binaries),
                   PATH=str(binaries) + os.pathsep + os.environ["PATH"], SSL_CERT_FILE=str(directory / "ca.crt"),
                   PC_TEST_ORIGIN=origin, NO_PROXY="127.0.0.1")
        env.pop("SSL_CERT_DIR", None)
        pin = subprocess.check_output(["pathchordctl", "keygen", "--identity-file", "egress.key"],
                                      cwd=tmp, env=env, text=True).strip()
        env["PC_TEST_EGRESS_PIN"] = pin
        (directory / "egress.yaml").write_text(f"""apiVersion: pathchord.io/v1
kind: EgressService
metadata: {{name: exit}}
spec:
  bind: 127.0.0.1:{data}
  identity: egress.key
  authorizationDb: auth.db
  controlSocket: {directory}/egress.sock
  web:
    bind: 127.0.0.1:{proxy.gateway}
    tokenFile: bearer
    protectedTransport: true
    pairingExchangeUrl: {origin}
""")
        def manage(path, body=None):
            conn = http.client.HTTPConnection("127.0.0.1", proxy.gateway, timeout=10)
            try:
                headers = {"Authorization": "Bearer " + admin, "Content-Type": "application/json",
                           "X-PathChord-Generation": "0", "X-Request-ID": secrets.token_hex(16)}
                conn.request("GET" if body is None else "POST", "/api/v1/" + path,
                             None if body is None else json.dumps(body), headers)
                reply = json.loads(conn.getresponse().read())
                assert reply["ok"]
                return reply["result"]
            finally:
                conn.close()

        daemon = subprocess.Popen(["pathchord-egressd", "--config", "egress.yaml"], cwd=tmp, env=env)
        client = None
        try:
            for _ in range(600):
                if (directory / "egress.sock").exists():
                    break
                assert daemon.poll() is None
                time.sleep(0.1)
            assert (directory / "egress.sock").exists(), "Egress failed to start"
            cmd = f"stty rows 200 cols 400; pathchordctl --socket ./egress.sock enroll invite --endpoint 127.0.0.1:{data} --qr --ascii"
            output = subprocess.run(["script", "-qec", cmd, "/dev/null"], cwd=tmp, env=env, capture_output=True, timeout=30)
            if output.returncode:
                raise RuntimeError(next((line for line in output.stdout.decode().splitlines()
                                         if line.startswith("pathchordctl:")), "invitation issuance failed"))
            matrix = output.stdout
            assert not manage("authorizations")["items"]
            image = png(matrix)
            client = subprocess.Popen([test, "--ignored", "--nocapture", "loopback_invitation"],
                                      cwd=tmp, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            client.stdin.write(struct.pack(">I", len(image)) + image)
            client.stdin.flush()
            line = next((line for line in client.stdout if b"REVIEW " in line), None)
            assert line, "desktop did not reach approval"
            review = json.loads(line.split(b"REVIEW ", 1)[1])
            item, = manage("invitations")["items"]
            assert item["state"] == "pending" and not manage("authorizations")["items"]
            assert review["device"] == item["ingress_id"] and review["fingerprint"] == item["public_key"]
            manage("invitations/" + item["id"] + "/approve",
                   {"ingress_id": item["ingress_id"], "public_key": item["public_key"]})
            client.communicate(b"approved\n", timeout=30)
            assert client.returncode == 0 and manage("authorizations")["items"][0]["state"] == "enabled"
            print("PASS CLI QR to PNG, desktop review, HTTPS receipt, Egress approval, explicit save, connected Session and owned shutdown")
        finally:
            for process in (client, daemon):
                if process and process.poll() is None:
                    process.terminate()
                    process.wait(timeout=10)
            proxy.shutdown()


if __name__ == "__main__":
    main()
