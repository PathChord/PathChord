#!/usr/bin/env python3
"""Exercise Docker Egress from native Ingress on a local Linux Docker bridge."""

import json
import os
import socket
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from container_fixture import LOOPBACK, ROOT, address, check, port, resource, run, socks

BIN = Path(os.environ.get("PATHCHORD_BIN_DIR", ROOT / "target/debug")).resolve()
IDENTITY = "/var/lib/pathchord/egress/identity.json"


def configure(directory, egress_key, proxy_port):
    config = directory / "ingress.json"
    config.write_text(json.dumps({
        "apiVersion": "pathchord.io/v1", "kind": "List", "metadata": {"name": "fixture"},
        "items": [
            resource("IngressService", "entry", ingressId="entry", dataDir="data",
                     credentialsDir="credentials", controlSocket="i.sock"),
            resource("Egress", "exit", host=LOOPBACK, port=int(os.environ["PATHCHORD_EGRESS_PORT"]),
                     publicKey=egress_key, capabilities={"tcp": True, "udp": True},
                     transit={}, trafficPolicyRef="default"),
            resource("TransitProxy", "local", protocol="direct"),
            resource("TrafficPolicy", "default", scheduler="effectiveCapacityWeighted"),
            resource("EgressRule", "all", order=10, catchAll=True, egressRef="exit"),
            resource("Listener", "proxy", type="mixed", bind=f"{LOOPBACK}:{proxy_port}",
                     protocols=["tcp", "udp"]),
            resource("DNSPolicy", "dns", defaultRoute="local", local={"servers": ["127.0.0.1:53"]}),
            resource("FallbackPolicy", "fallback", action="reject"),
        ],
    }))
    return config


def traffic(proxy, network, allowed):
    # Bind only to this project's bridge. A direct fallback cannot impersonate
    # the Egress container's source address at either target.
    gateway, source = network["Gateway"], network["IPAddress"]
    payload = os.urandom(128)
    with socket.socket() as target, socket.create_connection(proxy, timeout=15) as client:
        target.bind((gateway, 0))
        target.listen()
        target.settimeout(5)
        reply = socks(client, 1, target.getsockname())
        if not allowed:
            check(reply[1] != 0, "unauthorized TCP connection succeeded")
            return
        check(reply[1] == 0, "TCP CONNECT failed")
        client.sendall(payload)
        peer, remote = target.accept()
        with peer:
            peer.settimeout(5)
            check(remote[0] == source, "TCP bypassed Egress")
            peer.sendall(peer.recv(len(payload), socket.MSG_WAITALL))
            check(client.recv(len(payload), socket.MSG_WAITALL) == payload, "TCP echo failed")

    with socket.create_connection(proxy, timeout=5) as control, \
            socket.socket(type=socket.SOCK_DGRAM) as client, \
            socket.socket(type=socket.SOCK_DGRAM) as target:
        target.settimeout(5)
        client.settimeout(5)
        target.bind((gateway, 0))
        reply = socks(control, 3, ("0.0.0.0", 0))
        check(reply[1:4] == b"\x00\x00\x01", "UDP ASSOCIATE failed")
        relay = socket.inet_ntoa(reply[4:8]), int.from_bytes(reply[8:], "big")
        packet = b"\x00\x00\x00\x01" + address(target.getsockname()) + payload
        client.sendto(packet, relay)
        data, remote = target.recvfrom(2048)
        check(remote[0] == source and data == payload, "UDP bypassed Egress or changed payload")
        target.sendto(data, remote)
        check(client.recvfrom(2048) == (packet, relay), "UDP echo failed")


def main(directory):
    os.environ["PATHCHORD_EGRESS_BIND"] = LOOPBACK
    os.environ.setdefault("PATHCHORD_EGRESS_PORT", str(port()))
    project = "pc-egress-" + uuid.uuid4().hex[:12]

    def compose(*args):
        return run("docker", "compose", "-p", project, "-f",
                   ROOT / "packaging/docker/compose.egress.yaml", *args)

    def ctl(*args):
        return json.loads(compose("exec", "-T", "egress", "pathchordctl",
                                  "--role", "egress", "-o", "json", *args))["result"]

    def verify_enrollment(expected):
        items = ctl("get", "enrollments")["items"]
        check([(item["ingress_id"], item["state"]) for item in items] == [("entry", expected)],
              f"expected retained {expected} authorization")

    def start():
        compose("up", "-d", "--wait", "--wait-timeout", "30", "--force-recreate")
        cid = compose("ps", "-q", "egress")
        compose("exec", "-T", "egress", "test", "-S", "/run/pathchord/egress.sock")
        networks = json.loads(run("docker", "inspect", "--format",
                                  "{{json .NetworkSettings.Networks}}", cid))
        return cid, next(iter(networks.values()))

    def stop(cid):
        compose("stop", "-t", "10", "egress")
        check(run("docker", "inspect", "--format", "{{.State.ExitCode}}", cid) == "0",
              "Egress did not stop cleanly")

    def attempt(network, allowed):
        before = ctl("status")["runtime"]
        with subprocess.Popen([BIN / "pathchord-ingressd", "-c", config,
                               "--identity", directory / "identity.json"], cwd=directory) as daemon:
            try:
                deadline = time.monotonic() + 10
                while not (directory / "i.sock").exists():
                    check(daemon.poll() is None and time.monotonic() < deadline, "Ingress failed")
                    time.sleep(0.05)
                run(BIN / "pathchordctl", "--socket", directory / "i.sock", "wait",
                    "--for=connected" if allowed else "--for=ready", "--timeout=15s")
                traffic((LOOPBACK, proxy_port), network, allowed)
                after = ctl("status")["runtime"]
                check(after["accepted_paths"] > before["accepted_paths"], "no new Path attempt")
                check(bool(after["active_sessions"]) == allowed, "wrong Session state")
                check((after["admitted_paths"] > before["admitted_paths"]) == allowed,
                      "wrong Path admission outcome")
            finally:
                daemon.terminate()
                try:
                    daemon.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    raise
            check(daemon.returncode == 0, "Ingress did not stop cleanly")

    try:
        egress_key = json.loads(compose("run", "--rm", "-T", "--entrypoint", "pathchordctl",
                                        "egress", "-o", "json", "keygen", "--identity-file",
                                        IDENTITY))["public_key"]
        ingress_key = json.loads(run(BIN / "pathchordctl", "-o", "json", "keygen",
                                     "--identity-file", directory / "identity.json"))["public_key"]
        proxy_port = port()
        config = configure(directory, egress_key, proxy_port)
        cid, network = start()
        attempt(network, False)
        ctl("enroll", "add", "--ingress-id", "entry", "--public-key", ingress_key)
        attempt(network, True)
        stop(cid)
        replacement, network = start()
        check(cid != replacement, "Egress container was not recreated")
        verify_enrollment("enabled")
        # A fresh Session with the original pin proves identity and grant persistence.
        attempt(network, True)
        ctl("enroll", "revoke", "--ingress-id", "entry", "--yes")
        attempt(network, False)
        generation = ctl("status")["authorization_generation"]
        stop(replacement)
        cid, network = start()
        check(ctl("status")["authorization_generation"] == generation, "lost authorization history")
        verify_enrollment("revoked")
        attempt(network, False)
        stop(cid)
        print("Egress enrollment, TCP/UDP forwarding, revocation and recreation passed")
    finally:
        compose("down", "--volumes")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="pc-egress-") as temp:
        main(Path(temp))
