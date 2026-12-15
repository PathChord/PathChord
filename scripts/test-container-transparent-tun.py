#!/usr/bin/env python3
"""Exercise the TUN Compose profile on an internal bridge, without host routes."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import uuid

PROFILE = Path(__file__).resolve().parents[1] / "packaging/docker/transparent/compose.tun.yaml"
PYTHON = os.environ.get("PATHCHORD_TEST_PYTHON_IMAGE", "python:3.12-alpine")
QUERY = "1234010000010000000000000374756e04746573740000010001"

PEER = """
import selectors, socket
events = selectors.DefaultSelector()
for port, kind in [(19080, socket.SOCK_STREAM), (19081, socket.SOCK_DGRAM), (19053, socket.SOCK_DGRAM)]:
    sock = socket.socket(type=kind)
    sock.bind(("", port))
    if kind == socket.SOCK_STREAM:
        sock.listen()
    events.register(sock, selectors.EVENT_READ, port)
print("ready", flush=True)
while True:
    for event, _ in events.select():
        sock = event.fileobj
        if event.data == 19080:
            with sock.accept()[0] as conn:
                conn.sendall(conn.recv(64))
        else:
            data, address = sock.recvfrom(512)
            if event.data == 19053:
                data = data[:2] + bytes.fromhex("81800001000100000000") + data[12:] + bytes.fromhex("c00c000100010000003c0004c0000263")
            sock.sendto(data, address)
"""

CLIENT = """
import socket, sys
address, protocol, query = sys.argv[1:]
port = {"tcp": 19080, "udp": 19081, "dns": 53}[protocol]
with socket.socket(type=socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM) as sock:
    sock.settimeout(3)
    sock.connect((address, port))
    data = bytes.fromhex(query) if port == 53 else b"sample"
    sock.sendall(data)
    reply = sock.recv(512)
    if port == 53:
        assert reply[:2] == data[:2] and reply.endswith(socket.inet_aton("192.0.2.99")), reply
    else:
        assert reply == data, reply
"""


def run(*args, check=True):
    result = subprocess.run(args, text=True, capture_output=True, timeout=90)
    if check and result.returncode:
        raise RuntimeError(f"{args}: {result.stdout} {result.stderr}")
    return result


def exercise(directory):
    os.environ["PATHCHORD_APPLICATION_IMAGE"] = PYTHON
    project = "pc-tun-" + uuid.uuid4().hex[:10]
    override = directory / "test.json"
    compose = ["docker", "compose", "-p", project, "-f", PROFILE, "-f", override]
    fixture = {"networks": {"default": {"internal": True}}, "services": {
        "application": {"stop_grace_period": "1s"},
        "peer": {"image": PYTHON, "cap_drop": ["ALL"], "command": ["python", "-c", PEER]},
        "control": {"image": PYTHON, "cap_drop": ["ALL"], "command": ["sleep", "infinity"]},
    }}

    def execute(service, *command, check=True):
        return run(*compose, "exec", "-T", service, *command, check=check).stdout

    def counters():
        stats = json.loads(execute("ingress", "ip", "-j", "-s", "link", "show", "pctun0"))[0]
        return tuple(stats["stats64"][key]["packets"] for key in ("tx", "rx"))

    def snapshots():
        return (run("ip", "-4", "route", "show", "table", "all").stdout,
                run("ip", "-4", "rule", "show").stdout,
                execute("control", "cat", "/proc/net/route"))

    try:
        for restrictions, message in (({"cap_add": []}, "CAP_NET_ADMIN"), ({"devices": []}, "/dev/net/tun")):
            # Compose merges cap_add and devices. Remove them from a resolved
            # copy so each check drops precisely one prerequisite.
            model = json.loads(run("docker", "compose", "-p", project, "-f", PROFILE,
                                   "config", "--format", "json").stdout)
            model["networks"]["default"]["internal"] = True
            model["services"]["ingress"].update(restrictions)
            override.write_text(json.dumps(model))
            failed = run("docker", "compose", "-p", project, "-f", override, "run", "--rm",
                         "--pull", "never", "ingress", check=False)
            assert failed.returncode != 0 and message in failed.stderr, failed

        override.write_text(json.dumps(fixture))
        run(*compose, "up", "-d", "--pull", "never", "control", "peer")
        before = snapshots()
        peer = run(*compose, "ps", "-q", "peer").stdout.strip()
        address = run("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                      peer).stdout.strip()

        # Send a query to the peer on port 53. Only the policy resolver
        # on port 19053 can supply the fixture answer.
        config = directory / "config"
        config.mkdir()
        template = (PROFILE.parent / "tun/config.yaml").read_text()
        (config / "config.yaml").write_text(template.replace("127.0.0.11:53", f"{address}:19053"))
        fixture["services"]["ingress"] = {"volumes": [f"{config}:/etc/pathchord/ingress:ro"]}
        override.write_text(json.dumps(fixture))

        def capture():
            run(*compose, "up", "-d", "--pull", "never", "--force-recreate", "application")
            route = execute("ingress", "ip", "-4", "route", "get", address, "uid", "0")
            assert "dev eth0" in route, route
            for protocol in ("tcp", "udp", "dns"):
                first = counters()
                execute("application", "python", "-c", CLIENT, address, protocol, QUERY)
                last = counters()
                assert all(a < b for a, b in zip(first, last)), (protocol, first, last)
                print(f"{protocol} captured via pctun0 {first} -> {last}", flush=True)
            execute("control", "python", "-c", CLIENT, address, "tcp", QUERY)
            assert snapshots() == before, "host or standalone control routes changed"

        capture()
        application = run(*compose, "ps", "-q", "application").stdout.strip()
        run(*compose, "kill", "ingress")
        # An engine error while entering the container is not a traffic result.
        outage = "try:\n" + textwrap.indent(CLIENT, "    ") + """
except OSError as exc:
    print("unavailable", exc)
else:
    print("reachable")
"""
        probe = run("docker", "exec", application, "python", "-c", outage, address, "tcp", QUERY)
        print("Direct TCP during outage:", probe.stdout.strip(), flush=True)
        run(*compose, "rm", "-sf", "application", "routes", "ingress")
        capture()
        run(*compose, "stop", "application", "ingress")
        assert snapshots() == before
    finally:
        override.write_text(json.dumps(fixture))
        run(*compose, "down", "--timeout", "2", "-v", "--remove-orphans")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        exercise(Path(temp))
