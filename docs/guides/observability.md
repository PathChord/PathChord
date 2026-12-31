# Runtime observability

**English** | [简体中文](observability.zh-CN.md)

[Deployment and local operation](deployment.md) · [Configuration guide](configuration.md)

## Inspect runtime resources

On Ingress, inspect runtime state with these commands. Substitute IDs from the
lists for the placeholders.

```sh
pathchordctl api-resources
pathchordctl get sessions -o wide
pathchordctl get paths -o name
pathchordctl describe path SESSION_ID:PATH_ID
pathchordctl get streams --page-size 50
pathchordctl get listeners --no-headers
pathchordctl get subscriptions
pathchordctl status --watch
```

Types accept singular, plural and case variants. Names are case sensitive.
Use `TYPE NAME` or `TYPE/NAME`. Paths and Streams use `SESSION_ID:PATH_ID` and
`SESSION_ID:STREAM_ID` respectively. On Egress, use `get enrollment local-ingress`
to inspect one authorization. Pass the next token from an Ingress list with
`--page-token`. Add `-w` or `--watch` to `status` or `get` to refresh the
snapshot every second. Brief transitions can be missed. Press Ctrl+C to stop.
Omit watch when scripts need one JSON or YAML document.

## Export diagnostics

Use an actor with `metrics:read` to query diagnostics over the local control
socket. The response includes the process instance, retained Path termination
records, reason counters, and producer loss counters. On the Ingress host, run
the following commands to view diagnostics and export a bounded, redacted JSON
snapshot. These examples use the packaged Linux socket paths. Substitute the
configured socket if your deployment uses a different path.

```sh
pathchordctl --socket /run/pathchord/ingress.sock get diagnostics -o json
pathchordctl --socket /run/pathchord/ingress.sock export-diagnostics --file ingress-diagnostics.json -o json
```

On the Egress host, export its snapshot using the Egress control socket.

```sh
pathchordctl --socket /run/pathchord/egress.sock export-diagnostics --file egress-diagnostics.json
```

Use `--file` for a new JSON file and `-o json` or `--output yaml` to select
the receipt format. For compatibility, command-local `--output FILE` still
specifies the destination when `--file` is absent.

In the exported files, the Ingress records are under
`response.result.diagnostics.records` and the Egress records are under
`response.result.path_diagnostics.records`. Match admitted Path records by
`ids.session_id` and `ids.path_id` to see the trigger each role observed.

When a record list is empty, inspect `expired`, `evicted`, and `producer_drops`.
A nonzero value means the absence of a record does not prove that the stage
was never reached. Prometheus exposes `pathchord_path_terminations_total` and
`pathchord_diagnostic_records_dropped_total` when the authenticated Web
Gateway is enabled.

## Diagnose a temporary transport gap

On Ingress, compare `pathchordctl get sessions -o json` and
`pathchordctl get paths -o json` before, during and after a transport outage.
A `suspended` row has zero ready Paths. Watch `suspension_duration_ms` and
`suspension_last_reason`. A successful join preserves `session_id`, changes
`path_id` and increments `suspension_recoveries`. Check application byte
progress separately. The counters `suspension_count`, `suspension_expired`,
`suspension_rejected` and `suspension_udp_drops` distinguish the outcomes.

Both roles must support `session-suspend/1`. The 15-second window starts on
local detection. If the row disappears, check ticket availability, enrollment,
resource limits and application deadlines. A restart, explicit stop or trust
failure requires fresh authentication. Do not log private credentials or TLS
tickets. Direct and ordinary Proxy connections have no Session recovery.

## Target timeouts

When one connection stops transferring, compare its Stream ID with other
Streams on the same Session. Egress allows 10 seconds for a TCP target open
and 5 seconds for a UDP target open or send. A pending TCP write that makes
no progress for 30 seconds resets that Stream. Each successful partial write
renews the deadline. An idle TCP connection with no queued write can remain
open. Look for `stream_local_io_error` on Egress for a target write timeout.

## Detailed service logs

The service reads `PATHCHORD_LOG_LEVEL` at startup. It defaults to `info`.
Each level includes the levels above it in the table.

| Level | Events |
| --- | --- |
| `fatal` | Startup or runtime failures that make the service exit unsuccessfully |
| `error` | Listener failures and failed Sessions |
| `warn` | Path failures, failed connection or admission attempts, DNS and Stream I/O failures, retained subscription data after a failed refresh, and log queue loss |
| `info` | Service readiness and shutdown, listener start and stop, and orderly Session and Path closure |
| `debug` | Routing decisions, connection lifecycle, successful admission and target setup, and routine DNS and subscription outcomes |
| `trace` | Frame metadata, carrier writes, scheduling, retransmission, flow control, and DNS cache outcomes |
| `off` | Disables service log output |

For systemd, set
`Environment=PATHCHORD_LOG_LEVEL=trace` in a `[Service]` drop-in and
read the journal with `journalctl -u pathchord-ingressd -f` or
`journalctl -u pathchord-egressd -f`. For OpenRC, put
`export PATHCHORD_LOG_LEVEL=trace` in the corresponding
`/etc/conf.d/pathchord-ingressd` or `/etc/conf.d/pathchord-egressd`
and read the role-specific `service.log`.

DEBUG records listener, policy and DNS outcomes, subscription refreshes,
Path establishment and termination, and Stream connect and close events.
TRACE also records frame numbers and types, data offsets and byte counts,
ACK ranges, scheduler choices, retransmissions, flow-control limits, and
carrier write timings and outcomes. Correlate the two services using the
Session and Path IDs. Ingress includes the Transit Proxy ID, display name,
subscription ID, protocol, and chosen Egress endpoint index when available.
Egress can identify its local listener index.

For a slow download, match DEBUG `stream_progress` samples on both roles by
`session_id` and `stream_id`. Samples are at least one second apart. Compare
the Egress sender's contiguous ACK prefix and dispatch limit with the Ingress
receiver's delivered offset and peak reorder buffer since the last sample.
The cumulative microsecond counters `read_us`, `window_wait_us` and
`budget_wait_us` measure completed reads, waits for dispatch credit and
send reservations respectively. A wait still in progress appears only after
it completes. Compare deltas over the same Stream. A full window alone
does not identify the slow Path.

For interrupted transfers, check WARN `stream_reset` for the initiating side,
reason and I/O error kind, then check `path_error` and listener failures.
A peer reset can propagate as a local connection reset. A missing peer
reason or an unrecognized reason cannot establish the original cause.

JSON records go to stderr. The process exposes `log_drops` in its diagnostic
summary and emits `diagnostic_log_loss` when the sink can report queue loss.
The service's log manager controls retention. Detailed logs contain metadata
and omit credentials, keys, payload bytes, and raw peer error text.
