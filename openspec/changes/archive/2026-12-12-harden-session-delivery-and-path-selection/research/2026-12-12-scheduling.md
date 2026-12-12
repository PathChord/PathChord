# Path scheduling and worker measurements on 2026-12-12

These local Linux measurements cover separate questions. The link model
exercises the real scheduler against synthetic queues. The worker matrix
uses TLS, actual loopback connections and two separate Tokio runtimes.
Neither fixture measures a deployed network.

## Link model

Run from the workspace root.

```sh
cargo test --locked -p pathchord-e2e --test scheduler_baseline -- --nocapture
```

The [fixture](../../../../../crates/pathchord-e2e/tests/scheduler_baseline.rs)
sends 1,024 frames of 16 KiB under a 4 MiB credit limit. Each queue serves
100 Mbit/s. A single Path uses the first queue. Standby switches halfway
through the transfer without overlapping the two serialization intervals.
Aggregate uses the production scheduler and the given RTTs. Shared links
serialize through the same queue. Times include forward propagation and
ordered delivery. P99 measures the delay between a frame's arrival and
ordered release. The model has no random loss or retransmission.

| RTTs in ms | Queues | Single Mbit/s | Standby Mbit/s | Aggregate Mbit/s | Aggregate P99 delay in ms |
| --- | --- | ---: | ---: | ---: | ---: |
| 20 / 20 | Independent | 99.24 | 99.24 | 197.02 | 0 |
| 20 / 20 | Shared | 99.24 | 99.24 | 99.24 | 0 |
| 20 / 180 | Independent | 99.24 | 93.70 | 110.60 | 198.908 |

The two equal independent links split the work evenly. The asymmetric case
put 918 frames on the faster Path and 106 on the slower one. The modest
throughput gain came with substantial reordering delay. Extra Paths sharing
a bottleneck provided no throughput gain. These controls describe the
workload and do not introduce additional public scheduling modes.

## Worker matrix

```sh
cargo test --locked -p pathchord-e2e --test pathchord_tcp loopback_worker_matrix -- --ignored --nocapture
```

The [manual test](../../../../../crates/pathchord-e2e/tests/support/worker_benchmark.rs)
keeps eight concurrent Streams on one or four Sessions, with one direct Path
per Session. It checks every 4 KiB echo, discards eight warmup exchanges per
Stream and records 128 timed exchanges per Stream. The echo target runs on
its own worker. Each role uses a multi-thread Tokio runtime with the indicated
worker count, including the one-worker case. The order rotates across three
rounds. The table gives the median goodput of verified responses and the
median of the three per-round P99 echo times. The request bytes are excluded
from goodput.

| Ingress workers | Egress workers | One Session Mbit/s | P99 ms | Four Sessions Mbit/s | P99 ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 69.900 | 5.700 | 60.517 | 7.008 |
| 1 | 2 | 72.490 | 5.456 | 61.501 | 7.665 |
| 1 | 4 | 69.302 | 7.406 | 61.954 | 7.884 |
| 2 | 1 | 73.536 | 5.263 | 59.433 | 7.470 |
| 2 | 2 | 117.359 | 3.628 | 103.369 | 4.132 |
| 2 | 4 | 103.545 | 3.922 | 102.576 | 4.198 |
| 4 | 1 | 68.372 | 5.718 | 60.637 | 6.950 |
| 4 | 2 | 103.863 | 3.829 | 96.872 | 4.629 |
| 4 | 4 | 93.764 | 3.886 | 135.840 | 3.115 |

The test uses unoptimized builds on a shared host. The one-worker runtime
also differs from the Egress daemon's current-thread runtime. These timings
are sensitive to host scheduling and do not establish a worker default.
The role binaries keep their existing runtime settings.
