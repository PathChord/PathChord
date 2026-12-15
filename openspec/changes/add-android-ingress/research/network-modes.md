# Android network mode comparison

2026-12-15. Non-normative validation notes.

## Compatibility

The [suspension experiment](../../archive/2026-12-15-add-session-suspension/research/window.md)
compared 10, 15 and 30 seconds. Fifteen seconds retains work longer than the
shortest option while bounding slot pressure. Multiple physical networks
alone cannot restore a retired Session.

| Negotiated extensions | Last active Path lost, no reserve | Reserve behavior |
|---|---|---|
| Neither | Terminal cleanup and fresh bootstrap | No unrestricted standby join |
| Only `session-suspend/1` | Eligible owners wait up to 15 seconds | Cold recovery only |
| Only `path-usage/1` | Terminal cleanup and fresh bootstrap | A surviving reserve can be promoted |
| Both | Bounded suspension if no ready Path survives | Promote an authenticated reserve before attempting zero-Path recovery |

Capability bits 2 and 3 are independent. A standby counts for liveness only.
The two promotion frame numbers apply only to negotiated v2 Sessions. Code
17 had a different meaning in retired v1. The v2 decoder rejects promotion
without negotiation. Core vectors, TLS attachment tests and the actor tests
exercise negotiated and absent extensions. Stock legacy mixed-version runs
closed on final loss. The restart fixture required a new SessionID.

## Method

Use a dedicated API 28 x86_64 emulator with Wi-Fi and emulated LTE, the same
host and a single Egress with a one-Path baseline. The external shell app
maintains a single TCP socket to an echo target. Establish and confirm a
128-byte exchange, wait four seconds, exchange eight 8,192-byte blocks, then
disable Wi-Fi and exchange 256 bytes. Restore Wi-Fi and exchange 512 bytes.
Compare received bytes to the original buffers. Keep the same TUN owner.
Record the transport counters and Egress state separately from application
payload. The external test harness enables only the disposable emulator's
shell package. A cable or system default change on a production handset is
outside this experiment.

Capture only the loopback TCP port of the fixture Egress. Compare TCP payload
lengths without retransmitted segments to the client's per-generation counts.
Sample times differ because the application exports snapshots once per second.
The final capture includes late exchanges, teardown and peer writes that never
reach a lost interface. This comparison does not estimate a carrier invoice.
The virtual radio cannot supply physical energy, modem wakeups or roaming costs.

## Observations on 2026-12-15

The same open TCP connection echoed every block before and after each
handoff in all four runs. The table shows both directions of measured
outer traffic in bytes, including protocol control. The load interval is
the difference between the pre-load and post-load samples, with 65,536
application bytes sent and as many received. The final sample includes
initial connection setup and both handoffs.

| Mode | Wi-Fi during load | Virtual LTE during load | Virtual LTE at final sample | Suspensions |
|---|---:|---:|---:|---:|
| System default | 137575 | 0 | 7115 | 2 |
| Cold standby | 137234 | 0 | 7331 | 2 |
| Hot standby | 137450 | 375 | 12619 | 0 |
| Aggregation | 91689 | 46694 | 58939 | 0 |

The restricted reserve uses two-second heartbeats and avoids duplicate
aggregate status reports while an active Path carries them. The one-second
promotion retry, three-second degradation and six-second failure deadlines
stay unchanged. In the short idle sample with the initial 128-byte exchange,
observed cellular traffic changed from 841 to 375 bytes in hot standby.
It changed from 0 to 0 in both system and cold modes and from 2684 to 2343
in aggregation. During load, the corresponding pre-tuning samples were
0, 0, 936 and 71139 bytes in table order. The scheduler can vary the split
in aggregation. Single samples do not establish a power or bandwidth saving.

The isolated metered TCP carrier in the system run carried 7115 bytes in
the packet trace, matching the counter. The cold carrier carried 7331 bytes.
The cold capture also covered unrelated fixture runs, so only that carrier
was compared. The hot trace across all carriers contained 183474 TCP payload
bytes through shutdown versus 179203 in the last live sample. Aggregation
showed 182408 versus 178848 respectively. A packet capture can observe peer
bytes never consumed by the client. Kernel retransmissions, IP headers and
platform DNS resolver traffic are outside the socket counters.

Reducing the allowance below observed consumption removed the metered
carrier while an existing Stream continued on Wi-Fi. In another run,
Wi-Fi disappeared after the reserve was disallowed. Ingress suspended,
then resumed on Wi-Fi with metered usage unchanged at 3450 bytes.
