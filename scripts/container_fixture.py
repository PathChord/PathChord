"""Common helpers for Docker role integration tests."""

import socket
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOOPBACK = "127.0.0.1"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args):
    return subprocess.run(args, stdout=subprocess.PIPE, text=True, check=True,
                          timeout=60).stdout.strip()


def port():
    with socket.socket() as listener:
        listener.bind((LOOPBACK, 0))
        return listener.getsockname()[1]


def resource(kind, name, **spec):
    return {"apiVersion": "pathchord.io/v1", "kind": kind,
            "metadata": {"name": name}, "spec": spec}


def address(endpoint):
    return socket.inet_aton(endpoint[0]) + endpoint[1].to_bytes(2, "big")


def socks(stream, command, endpoint):
    stream.sendall(b"\x05\x01\x00")
    check(stream.recv(2, socket.MSG_WAITALL) == b"\x05\x00", "SOCKS5 negotiation failed")
    stream.sendall(bytes([5, command, 0, 1]) + address(endpoint))
    reply = stream.recv(10, socket.MSG_WAITALL)
    check(len(reply) == 10 and reply[0] == 5, "invalid SOCKS5 reply")
    return reply
