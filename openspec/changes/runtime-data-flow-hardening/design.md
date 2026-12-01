# Runtime data-flow hardening design

## Target I/O and resource ownership

An Egress worker owns the socket and target I/O of one UDP Association. Its
bounded channels carry datagrams, open results and terminal events. Session
control stays ordered in the Session actor. Worker identity lets the actor
discard completions that arrive after cancellation. Queue pressure can drop
a datagram. A target error closes its Association and releases its resources.
A closed Ingress receiver lets the actor reclaim an abandoned Association even
when the immediate close command cannot enter the queue.

TCP open results remain cached while a Stream is opening or active. Completed
requests provide bounded replay history. The target-connection permit covers
both opening and active I/O. An open deadline releases a pending reservation.
A target write deadline measures time without progress so a slow reader can
keep making partial writes. Expiry resets the affected Stream. Normal Path
retirement owns reader and writer cleanup when a Path becomes unavailable.

## Safe publication

The protected endpoint registry combines Web, configured destinations,
subscriptions and dynamic adapters. Each producer updates its own portion.
A transparent listener refuses new captures while required destinations are
unresolved. Resolution runs in the background and checks the current
inventory before publishing. Explicit proxy listeners can operate while an
unrelated hostname is unavailable.

A subscription candidate must fit the control inventory together with nodes
from other sources and nodes that still need to drain. The check precedes
changes to the active source or its disk cache. The same bound applies to
cache restoration. A coalesced notification wakes the configuration watcher
for a complete rescan after its event queue fills.

## Runtime observations

The Ingress samples each Session once per reporting pass. The publisher
computes totals from the samples and applies Egress, Session, Path and Stream
changes under one observation lock. Lifecycle owners record transition
timestamps. Listener events use bounded delivery with a dedicated consumer.
An event replay that exceeds the management envelope signals snapshot recovery.

## Validation

Use local actors with delayed target I/O, real loopback sockets, and the
daemon integration suite. Production load and native-platform validation
are recorded separately in the implementation status.
