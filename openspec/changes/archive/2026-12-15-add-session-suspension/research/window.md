# Suspension retention experiment

2026-12-14. Non-normative sizing evidence. Run `python3 openspec/changes/archive/2026-12-15-add-session-suspension/research/window.py` from the repository root.

Before the change, SessionActor::retire_path marked the final Path terminal through MultipathSession, dropped the Egress ticket registration and exited the loop. Cleanup then cancelled target tasks and released the application streams. Ingress retained its TLS configuration outside the actor. Recovery needs both that client inventory and the Egress owner's unspent tickets or pending claims. The existing stream send permits and ACK ledger must stay with the actor.

The deterministic model holds 33 socket pairs with 64 KiB of retained payload each (2,112 KiB peak). Each of eleven synthetic gaps is crossed with application deadlines of 10, 30 and 60 seconds. Success requires recovery strictly before both deadlines. Ties between application timeout and suspension expiry are attributed to the application. Each successful case transfers the retained bytes and verifies EOF on the original socket. Occupancy integrates the smaller of gap, deadline and window. Kernel buffers, allocator overhead and TLS are excluded.

| Window (s) | Completed | Expired | Application timeout | Slot seconds | Retained KiB seconds |
|---:|---:|---:|---:|---:|---:|
| 10 | 9 | 16 | 8 | 285 | 18240 |
| 15 | 15 | 10 | 8 | 347 | 22208 |
| 30 | 21 | 2 | 10 | 445 | 28480 |

Use 15 seconds. The first six extra completions cost 62 additional slot seconds versus 98 for the next six. This is a controlled trade-off for these inputs. Field outage distributions and actual process RSS were not measured. Real TLS and process tests must independently verify continuity.
