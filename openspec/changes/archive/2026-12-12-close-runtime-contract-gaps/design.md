# Runtime and configuration boundaries

Use the newest global Egress sample and elapsed monotonic time for admission.
Bound per-Stream reordering independently from Session buffering.
Keep terminal observations within the history budget and preserve live state.
Observe the selected Egress resource through a bounded notification queue and
periodic reconciliation so unrelated directory events cannot trigger restart.

The startup resource owns runtime paths, Web settings and the previous identity
fingerprint for explicit rotation. Configuration source, local control socket
and temporary identity remain command-line choices. Reject contradictory
direct rules during configuration validation.
