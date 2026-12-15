# Android probe, refresh and statistics measurements

## Scope

On 2026-12-15 the same non-root Pixel 7 (API 37, arm64-v8a) ran a
supplementary comparison of `650ac24` (base) and `b777131` (new). This
isolates an application workload from the earlier [Egress handoff and
reserve heartbeat trials](pixel-7.md). The earlier trials measure recovery
time, Stream survival and radio costs against JP. These runs use a local
provider, a direct adapter and an imported HTTP adapter. No Egress was
configured in this workload. The four policy choices therefore exercise
network admission and accounting, without creating aggregate or reserve
Paths to a peer.

The host served an uncredentialed Clash fixture and TCP echo endpoint on
the Wi-Fi LAN. The HTTP adapter accepted only a test CONNECT handshake.
Only the Android shell test client entered the VPN. Neither the default
data subscription nor roaming settings changed. Each trial denied roaming,
suppressed optional copies and set a 64 KiB metered limit.

## Procedure

1. Start a fresh service with one provider, a 60-second refresh interval,
   a three-second fetch timeout, two attempts and one-second backoff.
   Set the explicit TCP probe target on the same LAN, with a five-second
   period, two-second timeout, concurrency one and batch limit two.
2. After the initial fetch, run the client model's observer for the Profiles
   tab during an idle window. For the Nodes window request a refresh and
   a manual probe and send eight 8,192-byte challenges on one socket at
   1.25-second spacing. Compare the complete replies. The observation
   harness uses an instrumentation coroutine with the activity stopped
   to hold the display state constant. In ordinary app use observation
   stops with the lifecycle.
3. Request the Data, Overview and Apps tab observations in turn. In system
   mode also wait for the next scheduled refresh after the manual request.
   Run the base modes in system, cold, hot, aggregate order and the new
   modes in reverse order.
4. Read Perfetto power rails and Wi-Fi residency and the eight cores'
   idle counters at window boundaries. Record network counter differences
   separately from rail timestamps. CPU idle exits and Wi-Fi firmware
   awake entries are device-wide wakeup indicators. The phone was
   USB powered and dozing. The table reports elapsed milliseconds,
   socket bytes in both directions and summed energy across 24 rails.

## Observations

| Mode | Build | Window | ms | Wi-Fi bytes | LTE bytes | Rail sum mJ | CPU idle exits | Wi-Fi awake entries |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| system | base | idle | 12271 | 360 | 0 | 9402 | 30174 | 41 |
| system | base | load | 12226 | 131665 | 0 | 7909 | 19352 | 56 |
| system | new | idle | 12381 | 360 | 0 | 25079 | 97625 | 22 |
| system | new | load | 12434 | 131665 | 0 | 18904 | 63412 | 25 |
| cold | base | idle | 12242 | 360 | 0 | 5262 | 10954 | 67 |
| cold | base | load | 12363 | 131785 | 0 | 9226 | 29802 | 67 |
| cold | new | idle | 12321 | 360 | 0 | 4627 | 10236 | 67 |
| cold | new | load | 12180 | 131665 | 0 | 6675 | 13620 | 69 |
| hot | base | idle | 12186 | 360 | 0 | 6208 | 16230 | 66 |
| hot | base | load | 12220 | 131665 | 0 | 7729 | 11760 | 46 |
| hot | new | idle | 12252 | 360 | 0 | 10089 | 43990 | 72 |
| hot | new | load | 12226 | 131665 | 0 | 7980 | 17040 | 53 |
| aggregate | base | idle | 12293 | 360 | 0 | 7062 | 16223 | 71 |
| aggregate | base | load | 12212 | 131665 | 0 | 6181 | 10186 | 64 |
| aggregate | new | idle | 12214 | 360 | 0 | 9838 | 37748 | 57 |
| aggregate | new | load | 12218 | 131665 | 0 | 8421 | 20869 | 51 |

All 64 payload blocks matched and no application flow failed. Charging and
display state, unrelated processes and test order affect these short windows.
RSSI was −53 dBm and LTE RSRP −79 dBm at the sampled boundaries. Both
applications reported zero metered bytes. The device-wide mobile interface
delta was 7,668 bytes from setup to the last run, including unrelated work.
No real subscription credentials were used. Both test packages were removed.

The new system idle sample had a high CPU rail reading (1,002 mW) and
97,625 CPU idle exits. Repeating that build and mode produced 724 mW
across all rails at idle and 511 mW under load, compared with 2,026 and
1,520 mW respectively in the table. The repeat sampled 0.86 and 1.49
process CPU seconds around the 12.2-second windows using the process
user and system ticks at 100 Hz. Neither run establishes a battery-life
improvement. The repeat is reported separately to retain the original pair.

## Scheduling and failure checks

- The base observer attempted both native reads on every active tick.
  In all four new trials Profiles and Apps retained neither statistics
  object, Nodes and Overview received only the management snapshot and
  Data received only usage. The JVM tab test also records the invoked
  readers, including a failed read. A visible statistics page keeps its
  one-second cadence. The actual lifecycle and rotation were exercised
  separately by the API 28 emulator tests.
- All trials registered the initial and manual subscription fetches and
  observed both direct TCP probes and HTTP CONNECT handshakes. In the
  extended system runs, the next scheduled fetch arrived 61.094 seconds
  (base) and 61.186 seconds (new) after the manual fetch reached the
  fixture. The 60-second interval is measured from refresh completion.
  Each extended run recorded 17 direct probes and 16 CONNECT handshakes.
  These measurements include the manual probe. They do not assert an
  exact interval between individual server arrivals.
- In a separate new-build run the provider initially succeeded and then
  returned HTTP 503. The first request reached the fixture 426 ms after
  the host began the manual command. Exactly two attempts occurred,
  1.45 seconds apart, with no third attempt during the nine-second
  observation. The imported adapter remained probeable after failure.
- Rust tests cover parking the probe timer without a primary network,
  skipping missed batches, cancelling an in-flight scheduled probe,
  retaining a manual request across storage backoff, waiting for fetch
  capacity, and draining old nodes. The normal managed worker now waits
  for the earliest eligible deadline, completion or explicit request
  instead of scanning once per second. An empty managed inventory has
  no periodic refresh deadline. The reloadable daemon retains its tick.
  Separate tests cover shared provider byte budgets, heartbeat degradation,
  recovery, expired promotions and stale observations. Protocol deadlines
  and configured fetch limits were unchanged.
