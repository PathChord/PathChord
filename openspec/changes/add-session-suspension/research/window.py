"""Deterministic model. Time is simulated, payload and socket ownership are real."""
from socket import socketpair, SHUT_WR, MSG_WAITALL
from contextlib import ExitStack
from itertools import product

GAPS = (1, 5, 9, 10, 12, 14, 15, 20, 29, 30, 45)
TIMEOUTS = (10, 30, 60)
PAYLOAD = 64 * 1024


def run(grace):
    completed = expired = timed_out = slot_seconds = 0
    with ExitStack() as stack:
        sessions = []
        for gap, timeout in product(GAPS, TIMEOUTS):
            local, target = (stack.enter_context(s) for s in socketpair())
            sessions.append((gap, timeout, local, target, bytearray(PAYLOAD)))
        for gap, timeout, local, target, retained in sessions:
            slot_seconds += min(gap, grace, timeout)
            if gap < min(grace, timeout):
                for start in range(0, PAYLOAD, 4096):
                    local.sendall(retained[start:start+4096])
                    assert target.recv(4096, MSG_WAITALL) == retained[start:start+4096]
                local.shutdown(SHUT_WR)
                assert target.recv(1) == b""
                completed += 1
            elif timeout <= grace:
                timed_out += 1
            else:
                expired += 1
            retained.clear()
            local.close()
            target.close()
    print(grace, completed, expired, timed_out, slot_seconds, slot_seconds * PAYLOAD // 1024)


if __name__ == "__main__":
    print("seconds completed expired application_timeout slot_seconds retained_KiB_seconds")
    for seconds in (10, 15, 30):
        run(seconds)
