#!/usr/bin/env python3
"""Local Linux Docker test for two enrolled Egress nodes and forced Path loss."""

import json
import os
import select
import socket
import socketserver
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack
from pathlib import Path

from container_fixture import LOOPBACK, ROOT, check, port, resource, run, socks

DOCKER = ROOT / "packaging/docker"


class Relay(socketserver.BaseRequestHandler):
    """Pass through the first two Path connections and prevent replenishment."""

    def handle(self):
        with self.server.lock:
            if len(self.server.paths) == 2:
                return
            self.server.paths.append(self.request)
        with socket.create_connection(self.server.target, timeout=5) as upstream:
            try:
                while True:
                    for src in select.select([self.request, upstream], [], [])[0]:
                        data = src.recv(65536)
                        if not data:
                            return
                        dest = upstream if src is self.request else self.request
                        dest.sendall(data)
            except ConnectionError:
                pass


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        request, stream = self.request
        if request[12:] != b"\x07fixture\x04test\x00\x00\x01\x00\x01":
            return
        response = (request[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
                    + request[12:] + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x01\x00\x04"
                    + socket.inet_aton(self.server.gateway))
        self.server.queried.set()
        stream.sendto(response, self.client_address)


def start(stack, server):
    stack.enter_context(server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return server.server_address[1]


def fixture(stack, directory, name, role):
    cfg = directory / name
    cfg.mkdir(mode=0o755)
    project = f"pc-{name}-{uuid.uuid4().hex[:10]}"
    base = "ingress-host" if role == "ingress" else "egress"
    compose = ("docker", "compose", "-p", project, "-f", DOCKER / f"compose.{base}.yaml")
    if role == "egress":
        service = (DOCKER / "egress/service.yaml").read_text()
        (cfg / "service.yaml").write_text(service.replace("egressId: exit", f"egressId: {name}"))
        overlay = directory / f"{name}.json"
        overlay.write_text(json.dumps({"services": {"egress": {
            "volumes": [f"{cfg}:/etc/pathchord/egress:ro"]}}}))
        compose += ("-f", overlay)
    else:
        os.environ["PATHCHORD_INGRESS_CONFIG"] = str(cfg)
    stack.callback(run, *compose, "down", "-v")
    pin = json.loads(run(*compose, "run", "--rm", "-T", "--entrypoint", "pathchordctl",
                         role, "-o", "json", "keygen", "--identity-file",
                         f"/var/lib/pathchord/{role}/identity.json"))["public_key"]
    return compose, pin


def exchange(client, target):
    payload = os.urandom(160)
    client.sendall(payload)
    check(target.recv(len(payload), socket.MSG_WAITALL) == payload, "stream data lost")
    target.sendall(payload)
    check(client.recv(len(payload), socket.MSG_WAITALL) == payload, "stream echo lost")


def test(directory, stack):
    os.environ.update(PATHCHORD_EGRESS_BIND=LOOPBACK, PATHCHORD_EGRESS_PORT="0")
    ingress, identity = fixture(stack, directory, "entry", "ingress")
    docs = [resource("TransitProxy", "direct-path", protocol="direct"),
            resource("TrafficPolicy", "default", scheduler="effectiveCapacityWeighted"),
            resource("IngressService", "local", ingressId="entry",
                     dataDir="/var/lib/pathchord/ingress",
                     credentialsDir="/var/lib/pathchord/ingress/credentials",
                     controlSocket="/run/pathchord/ingress.sock",
                     identity="/var/lib/pathchord/ingress/identity.json"),
            resource("FallbackPolicy", "default", action="reject")]
    relay = socketserver.ThreadingTCPServer((LOOPBACK, 0), Relay)
    relay.daemon_threads = True
    relay.paths = []
    relay.lock = threading.Lock()
    peers = []
    listeners = []
    for order, name in enumerate(("east", "west"), 1):
        compose, key = fixture(stack, directory, name, "egress")
        run(*compose, "up", "-d", "--wait", "--wait-timeout", "30")
        cid = run(*compose, "ps", "-q", "egress")
        net = next(iter(json.loads(run("docker", "inspect", cid))[0]["NetworkSettings"]["Networks"].values()))
        ctl = (*compose, "exec", "-T", "egress", "pathchordctl", "--role", "egress", "-o", "json")
        run(*ctl, "enroll", "add", "--ingress-id", "entry", "--public-key", identity)
        endpoint = int(run(*compose, "port", "egress", "7443").split(":")[-1])
        if name == "east":
            relay.target = LOOPBACK, endpoint
            endpoint = start(stack, relay)
            east = ctl
            gateway = net["Gateway"]
        listener = LOOPBACK, port()
        listeners.append(listener)
        docs += [
            resource("Egress", name, host=LOOPBACK, port=endpoint, publicKey=key, transit={},
                     capabilities={"tcp": True, "udp": True}, trafficPolicyRef="default",
                     pathPool={"minUsablePaths": 1, "targetUsablePaths": 2}),
            resource("Listener", name, type="http" if name == "east" else "socks5",
                     bind=f"{LOOPBACK}:{listener[1]}",
                     protocols=["tcp"] if name == "east" else ["tcp", "udp"]),
            resource("EgressRule", name, order=order, match={"listenerRefs": [name]}, egressRef=name),
        ]
        peers.append(net)
    dns = socketserver.UDPServer((LOOPBACK, 0), Dns)
    dns.gateway = gateway
    dns.queried = threading.Event()
    dns_port = start(stack, dns)
    docs.append(resource("DNSPolicy", "dns", defaultRoute="local",
                         local={"servers": [f"{LOOPBACK}:{dns_port}"]}))
    (directory / "entry/config.json").write_text(json.dumps({
        "apiVersion": "pathchord.io/v1", "kind": "List", "metadata": {"name": "fixture"}, "items": docs}))
    run(*ingress, "up", "-d", "--wait", "--wait-timeout", "30")
    run(*ingress, "exec", "-T", "ingress", "pathchordctl", "is-connected")

    def wait_paths(count):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            state = json.loads(run(*east, "status"))["result"]["runtime"]
            if state["active_paths"] == count and state["active_sessions"] == 1:
                return
            time.sleep(0.1)
        raise RuntimeError(f"expected {count} active Paths on the east Session")

    with ExitStack() as traffic:
        wait_paths(2)
        # DNSPolicy applies to UDP port 53 before ordinary Egress selection.
        with socket.create_connection(listeners[1], timeout=5) as control, \
                socket.socket(type=socket.SOCK_DGRAM) as udp:
            reply = socks(control, 3, ("0.0.0.0", 0))
            check(reply[1:4] == b"\x00\x00\x01", "DNS association failed")
            address = socket.inet_ntoa(reply[4:8]), int.from_bytes(reply[8:], "big")
            header = b"\x00\x00\x00\x01\x7f\x00\x00\x01\x00\x35"
            query = (b"\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                     b"\x07fixture\x04test\x00\x00\x01\x00\x01")
            udp.settimeout(5)
            udp.sendto(header + query, address)
            response = udp.recv(2048)
            check(response.startswith(header + query[:2]) and dns.queried.is_set()
                  and response.endswith(socket.inet_aton(gateway)), "DNS policy failed")
        connections = []
        for index, (proxy, network) in enumerate(zip(listeners, peers)):
            target = traffic.enter_context(socket.socket())
            target.bind((network["Gateway"], 0))
            target.listen()
            target.settimeout(10)
            client = traffic.enter_context(socket.create_connection(proxy, timeout=10))
            if index == 0:
                host = "%s:%d" % target.getsockname()
                client.sendall(f"CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
                with client.makefile("rb") as stream:
                    check(stream.readline().startswith(b"HTTP/1.1 200"), "HTTP CONNECT failed")
                    while stream.readline() not in (b"", b"\r\n"):
                        pass
            else:
                check(socks(client, 1, target.getsockname())[1] == 0, "SOCKS5 CONNECT failed")
            peer, source = target.accept()
            traffic.enter_context(peer)
            peer.settimeout(10)
            check(source[0] == network["IPAddress"], "flow used the wrong Egress")
            connections.append((client, peer))
            exchange(client, peer)
        relay.paths[0].shutdown(socket.SHUT_RDWR)
        wait_paths(1)
        for pair in connections:
            exchange(*pair)
    print("Controlled DNS, Egress selection, and existing Streams after Path loss passed.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        test(Path(tmp), stack)
