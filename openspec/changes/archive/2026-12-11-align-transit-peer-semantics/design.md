# Transit source semantics and wire behavior

## Context

A stored normalized node is reused for admission on later startups. TLS and
transport defaults must therefore be resolved with the original source format.

## Decisions

- Normalize Clash UDP flags, TUIC heartbeat units and omitted ALPN, Hysteria2
  rates and port ranges, WebSocket TLS identity and the gRPC service at import.
  Represent HTTP/1.1 and fixed HTTP/2 independently from sing-box's TLS-selected
  HTTP transport. Choose HTTP request alternatives per carrier connection.
- Defer the HTTP/1 response check until the application reads. Preserve buffered
  data and partial I/O. The first Clash HTTP/1 request carries its payload with
  a Content-Length, including over TLS. Respect configured TLS verification.
- Update the normalized cache version. Recover old snapshots using the existing
  authenticated refresh path because some previously omitted fields lost their
  original meaning.
- Use peer-compatible client identifiers, VMess framing, SS2022 counters and
  replay handling. Apply the default and negotiated AnyTLS rules to writes.
- Reuse a healthy authenticated Hysteria2 or TUIC connection per adapter,
  including sequential connections. Retain at most one idle connection for 60
  seconds. Route incoming UDP by association, isolate stream closure, and
  release background tasks when the adapter and its last active lease are gone.
  Failure invalidates the carrier. Never replay a partially sent request.
- For a Clash SOCKS5 source, explicit UDP with TLS authorizes UDP ASSOCIATE on
  the verified TLS control connection. UoT retains its own encapsulation.

## Risks and checks

Source format conflation may also change working native configurations. Check
omission and explicit values separately. Check duplicate, delayed and out-of-order
datagrams, cancellation and independent flow lifetime on shared carriers. Verify
ordinary payload against independently packaged local peers.
