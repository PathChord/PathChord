# Pixel 7 network and power measurements

These are observations from 2026-12-15. The non-root Android 17 phone
(API 37, arm64-v8a) was USB powered with the screen dozing. A temporary
identity was enrolled on JP. Wi-Fi and LTE were available together. The
active and default data subscriptions matched and the internet-capable
cellular bearer reported `NOT_ROAMING`. A second SIM reported roaming.
No test switched subscriptions or enabled roaming. Only the shell test
client was on the debug VPN allowlist.

## Matched workload

The current debug build ran in system, cold, hot and aggregate order.
The comparison APK ran in reverse order. Both used the same signing
certificate and kept the same private identity. The comparison restored
the client reserve heartbeat and its jitter reference to one second.
The current client uses two seconds. The deployed Egress stayed fixed,
including its suppression of redundant status reports on reserves.
These runs isolate the client change only. They complement the
[controlled network comparison](network-modes.md).

Each trial established a fresh Session to the same IPv4 endpoint via
direct Transit. A temporary echo target on the Egress host accepted
connections only from that host. A single TCP socket exchanged a 128-byte
challenge and waited four seconds. Each idle window targeted 12 seconds.
The load window exchanged eight 8,192-byte blocks at 1.5-second intervals
on that same socket, waiting for each response. All 64 blocks matched.
The reported window lengths include sampling overhead and late replies.
No live provider, automatic refresh or explicit latency probe contributed
traffic. The instrumentation polled the same management snapshot once
per second in both builds. No production protocol deadline was extended.

## Device counters

The two traffic columns sum both directions of the client's physical
socket counters, including protocol maintenance. Perfetto `android.power`
provided cumulative energy and state residency snapshots. Modem and
WLAN/Bluetooth means use each rail's energy delta divided by its elapsed
time. Rail sum covers 24 monitored channels. CPU counts sum idle transitions
across eight cores. Wi-Fi counts entries into the firmware AWAKE state.
These are device-wide activity indicators. They cannot attribute wakeups
to a single app or estimate unplugged battery life. LTE RSRP was −69 dBm
at the endpoints. Wi-Fi RSSI was approximately −55 to −53 dBm.

| Mode | Client | Window | ms | Wi-Fi B | LTE B | Modem mW | WLAN/BT mW | Rail sum mJ | CPU idle exits | Wi-Fi awake entries |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| system | baseline | idle | 12442 | 4518 | 0 | 10 | 254 | 10875 | 22619 | 51 |
| system | tuned | idle | 12445 | 4057 | 0 | 11 | 227 | 9270 | 15577 | 46 |
| system | baseline | load | 12441 | 177555 | 0 | 9 | 318 | 9567 | 15466 | 11 |
| system | tuned | load | 12922 | 171588 | 0 | 13 | 283 | 9603 | 18471 | 22 |
| cold | baseline | idle | 12442 | 4775 | 0 | 223 | 287 | 12415 | 16272 | 39 |
| cold | tuned | idle | 12475 | 3518 | 0 | 11 | 236 | 8760 | 14561 | 40 |
| cold | baseline | load | 12461 | 167740 | 0 | 76 | 333 | 10432 | 11707 | 10 |
| cold | tuned | load | 12460 | 160428 | 0 | 10 | 286 | 9138 | 12439 | 12 |
| hot | baseline | idle | 12430 | 3957 | 2437 | 449 | 256 | 15651 | 26661 | 42 |
| hot | tuned | idle | 12414 | 3927 | 1561 | 438 | 235 | 13710 | 11928 | 40 |
| hot | baseline | load | 13154 | 172706 | 4259 | 456 | 323 | 16175 | 12616 | 19 |
| hot | tuned | load | 12443 | 174661 | 2314 | 424 | 269 | 13966 | 11961 | 17 |
| aggregate | baseline | idle | 12504 | 4370 | 4421 | 463 | 336 | 20267 | 47097 | 23 |
| aggregate | tuned | idle | 12443 | 4173 | 3358 | 450 | 250 | 14748 | 12181 | 35 |
| aggregate | baseline | load | 12643 | 78134 | 85985 | 455 | 317 | 16067 | 19976 | 13 |
| aggregate | tuned | load | 12715 | 86129 | 91772 | 477 | 295 | 15595 | 12312 | 24 |

Idle hot standby carried 1,561 LTE bytes with the current client and
2,437 with the baseline. Modem power still averaged 438 and 449 mW
respectively. Small maintenance packets can coincide with a sustained
radio cost. System and cold mode carried zero LTE bytes during both
stationary workloads. The baseline cold trial followed a hot trial and
still measured 223 mW on the modem during its idle window. Radio tail
time, unrelated phone activity and order effects are plausible contributors.
One short pair per mode cannot establish an energy saving. Keep system
selection as the default and require explicit consent for the other modes.

## Handoff with the deployed JP Egress

Separate runs opened one TCP socket per trial, verified a 128-byte echo,
disabled Wi-Fi, waited for the Android LTE binding and a nonzero metered
counter, and sent 256 bytes over the same socket. The LTE column includes
callback observation, polling and the reply after the Wi-Fi command.
The return column times a separate 512-byte exchange once Wi-Fi was
eligible again. These are different intervals. No synthetic performance
threshold was applied. The harness never reconnected the client socket.

| Mode | Client | LTE response after cut (s) | Return echo RTT (ms) | Confirmed replacements of the application socket |
| --- | --- | ---: | ---: | ---: |
| system | baseline | 3.405 | 291.45 | 0 |
| system | tuned | 2.18 | 292.82 | 0 |
| cold | baseline | 3.62 | 319.55 | 0 |
| cold | tuned | 3.28 | 965.17 | 0 |
| hot | baseline | 3.232 | 304.56 | 0 |
| hot | tuned | 1.681 | 320.91 | 0 |
| aggregate | baseline | 1.187 | 308.9 | 0 |
| aggregate | tuned | 2.457 | 594.07 | 0 |

The shell client stayed on the same VPN interface. The observed underlying
transport changed to cellular and back to Wi-Fi or Wi-Fi with cellular
standby. For each completed trial, Path termination and Session closure
records from JP shared one SessionID. The eight trials had different
SessionIDs. Hot standby and aggregation retained overlapping Paths.
The system and cold trials used suspension. After return, each optional
mode switched back to system selection and verified another 64-byte echo.
One preliminary run stopped at a harness assertion because it treated
historical Wi-Fi usage counters as a live binding. The completed trials
checked Android connectivity and the current Egress state separately.

When a hot reserve was active, reducing the metered allowance below
already recorded consumption retired it. Cutting Wi-Fi then suspended
the Session. The metered counter stayed at 3,465 bytes across the cut.
The original socket responded again after Wi-Fi returned and the client
reported one recovery after 6,700 ms suspended. Delayed promotion handling
is additionally covered by the host tests for withdrawn policies and
expired promotions. No late frame was injected into the deployed peer.

## Full loss and recovery

In a separate system-mode trial, mobile data was paused on the default
subscription before Wi-Fi was turned off. Android had no usable internet
transport. The VPN remained present and JP preserved the Session. Restoring
Wi-Fi and re-enabling data on the same subscription recovered the original
socket after 6,316 ms of reported suspension. The phone also passed
`DeploymentTest.ignoresLateNetworkLoss` for stale default-network callbacks.

The negative control used an isolated Egress on the test host reached
over Wi-Fi, with a source-restricted TCP relay to the unmodified v0.2.0
release binary. JP stayed on the suspension-capable build. The binary
was checked against the release archive checksum. A previously retained
development binary with the same version string actually supported
suspension and was excluded from the negative control.

| Route | Before outage | Original socket with both transports down | Fresh socket after return |
| --- | --- | --- | --- |
| Egress without suspension | Echo | Closed | Echo with a different SessionID |
| Direct | Echo | Closed | Echo |
| Ordinary HTTP CONNECT Proxy | Echo | Closed | Echo |

Ingress reported zero Sessions during the negative control outage.
The old Egress briefly retained its previous view before observing the
closure. Its termination records subsequently showed different SessionIDs
before and after reconnection. Independent listeners verified that Direct
and HTTP CONNECT traffic reached the intended endpoints.

## Verification boundaries and cleanup

The [Rust workspace run](https://github.com/PathChord/PathChord/actions/runs/49454698091/job/152236645340)
covered delayed heartbeat acknowledgments, degradation and recovery,
withdrawn reserve promotion and cancelled or expired promotions. Provider
tests checked a shared refresh body budget across interrupted downloads and
malformed retries. These checks do not measure the incremental device cost
of provider refresh, latency probes or changing the statistics cadence.

The host monitored the active subscription, roaming state and mobile
interface byte counters. One early guard stopped a setup attempt because
the VPN reported multiple underlying transports. Subsequent checks
distinguished physical internet bearers from the VPN. The mobile interface
sum increased by 1,275,026 bytes across the guarded runs, including other
apps and protocol overhead. This is a device counter, not a carrier invoice.
The debug app enforced an additional metered limit of at most 512 KiB per
trial. No trial changed the default SIM or enabled roaming.

The JP grant was revoked, deleted and checked for absence. The isolated
Egress processes stopped, both test packages were uninstalled and the
temporary ADB mappings were removed. Wi-Fi and default mobile data were
restored. The owner retained control of their original VPN.
