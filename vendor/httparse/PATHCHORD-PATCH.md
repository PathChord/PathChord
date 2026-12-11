# PathChord httparse patch

The source and licenses come from crates.io `httparse` 1.10.1,
SHA-256 `6dbf3de79e51f3d586ab4cb9d5c3e2c14aa28ed23d180cf89b4df0454a69cc87`.

The request parser rejects literal fragment delimiters before Hyper converts the
request target into an `http::Uri`, which discards fragments. This covers each
request on a persistent HTTP/1 connection. Percent-encoded octets are preserved.
The Ingress `http_proxy` integration tests exercise this behavior over a socket.
