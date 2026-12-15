#!/usr/bin/env python3
"""Exercise bridge TCP proxies and the Linux host SOCKS5 UDP profile."""

import http.client
import json
import os
import socket
import tempfile
import time
import uuid
from pathlib import Path

from container_fixture import LOOPBACK, ROOT, address, check, port, run, socks

DOCKER = ROOT / "packaging/docker"


def bridge():
    project = f"pc-bridge-{uuid.uuid4().hex[:10]}"
    compose = ("docker", "compose", "-p", project, "-f", DOCKER / "compose.ingress.yaml")
    proxy = (LOOPBACK, port())
    os.environ["PATHCHORD_INGRESS_PORT"] = str(proxy[1])
    try:
        run(*compose, "up", "-d", "--wait", "--wait-timeout", "30")
        cid = run(*compose, "ps", "-q", "ingress")
        info = json.loads(run("docker", "inspect", cid))[0]
        host = info["HostConfig"]
        check(host["ReadonlyRootfs"] and not host["Privileged"] and not host["Devices"],
              "expected a read-only container without privileged mode or devices")
        run(*compose, "exec", "-T", "ingress", "sh", "-ec", """
            test "$(id -u):$(id -g)" = 10001:10001
            grep -Eq "^CapEff:[[:space:]]+0+$" /proc/1/status
            grep -Eq "^CapPrm:[[:space:]]+0+$" /proc/1/status
            test ! -e /dev/net/tun
            test -s /etc/ssl/certs/ca-certificates.crt
            test -S /run/pathchord/ingress.sock
            test "$(stat -c %a /run/pathchord/ingress.sock)" = 660
            test "$(stat -c %a /var/lib/pathchord/ingress)" = 700
            grep -q " /etc/pathchord/ingress ro," /proc/self/mountinfo
            grep -q " /run/pathchord .* - tmpfs " /proc/self/mountinfo
        """)
        network = info["NetworkSettings"]["Networks"][f"{project}_default"]
        published = info["NetworkSettings"]["Ports"]["7890/tcp"]
        check(published == [{"HostIp": LOOPBACK, "HostPort": str(proxy[1])}], "unsafe binding")
        run(*compose, "exec", "-T", "ingress", "pathchordctl", "config", "validate")
        run(*compose, "exec", "-T", "ingress", "pathchordctl", "is-ready")

        # The peer reaches the container IP directly, bypassing Docker's host binding.
        rejected = run("docker", "run", "--rm", "--network", f"{project}_default",
                       "--cap-drop=ALL", "--entrypoint", "sh", info["Config"]["Image"],
                       "-ec", r"nc -zw 2 ingress 7890; printf '\005\001\000' | nc -w 2 ingress 7890 | wc -c")
        check(rejected == "0", "unauthorized bridge peer negotiated a SOCKS session")

        with socket.socket() as target:
            target.bind((network["Gateway"], 0))
            target.listen()
            target.settimeout(5)
            authority = "%s:%d" % target.getsockname()
            for method in ("GET", "CONNECT", "SOCKS5"):
                with socket.create_connection(proxy, timeout=5) as client:
                    if method == "SOCKS5":
                        check(socks(client, 1, target.getsockname())[1] == 0, "SOCKS5 failed")
                    else:
                        uri = authority if method == "CONNECT" else f"http://{authority}/probe"
                        client.sendall(f"{method} {uri} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                    peer, remote = target.accept()
                    with peer:
                        peer.settimeout(5)
                        check(remote[0] == network["IPAddress"], "request bypassed Ingress")
                        if method == "GET":
                            check(peer.makefile("rb").readline().startswith(b"GET /probe "), "bad URI")
                            peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\necho")
                            response = http.client.HTTPResponse(client)
                            response.begin()
                            check(response.status == 200 and response.read() == b"echo", "GET failed")
                        else:
                            if method == "CONNECT":
                                response = http.client.HTTPResponse(client)
                                response.begin()
                                check(response.status == 200, "CONNECT failed")
                            client.sendall(b"test")
                            check(peer.recv(4, socket.MSG_WAITALL) == b"test", "bad tunnel request")
                            peer.sendall(b"echo")
                            check(client.recv(4, socket.MSG_WAITALL) == b"echo", "bad tunnel response")
    finally:
        run(*compose, "down", "-v")
    print("Bridge mixed HTTP, CONNECT, SOCKS5 TCP and peer restriction passed.")


def host(directory):
    compose = ("docker", "compose", "-p", f"pc-host-{uuid.uuid4().hex[:10]}",
               "-f", DOCKER / "compose.ingress-host.yaml")
    proxy = (LOOPBACK, port())
    # Keep other host listeners untouched by choosing a temporary loopback port.
    os.environ["PATHCHORD_INGRESS_CONFIG"] = str(directory)
    config = (DOCKER / "ingress-host/service.yaml").read_text()
    (directory / "service.yaml").write_text(config.replace(":7890", f":{proxy[1]}"))
    directory.chmod(0o755)
    try:
        run(*compose, "up", "-d", "--wait", "--wait-timeout", "30")
        with socket.socket(type=socket.SOCK_DGRAM) as target, \
                socket.socket(type=socket.SOCK_DGRAM) as client:
            target.bind((LOOPBACK, 0))
            target.settimeout(5)
            client.settimeout(5)
            with socket.create_connection(proxy, timeout=5) as control:
                reply = socks(control, 3, ("0.0.0.0", 0))
                check(reply[1:4] == b"\x00\x00\x01", "UDP ASSOCIATE failed")
                relay = socket.inet_ntoa(reply[4:8]), int.from_bytes(reply[8:], "big")
                check(relay[0] == LOOPBACK and relay[1] > 0, "invalid relay endpoint")
                for payload in (b"first", b"second"):
                    packet = b"\x00\x00\x00\x01" + address(target.getsockname()) + payload
                    client.sendto(packet, relay)
                    data, remote = target.recvfrom(2048)
                    check(data == payload, "UDP changed payload")
                    target.sendto(data, remote)
                    check(client.recvfrom(2048) == (packet, relay), "UDP round trip failed")
            deadline = time.monotonic() + 5
            with socket.socket(type=socket.SOCK_DGRAM) as probe:
                while True:
                    try:
                        probe.bind(relay)
                        break
                    except OSError:
                        check(time.monotonic() < deadline, "relay remained open after TCP close")
                        time.sleep(0.05)
    finally:
        run(*compose, "down", "-v")
    print("Linux host SOCKS5 UDP ASSOCIATE, datagrams and relay cleanup passed.")


if __name__ == "__main__":
    os.environ.pop("PATHCHORD_INGRESS_CONFIG", None)
    bridge()
    with tempfile.TemporaryDirectory() as tmp:
        host(Path(tmp))
