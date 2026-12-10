# Session handshake and Path join selection

## Selection

Use TLS 1.3 with mutual ML-DSA-65 public-key enrollment at bootstrap and fresh X25519MLKEM768 on every Path. A resumed Path presents one previously unused stateful ticket. Both permitted AEAD suites use SHA-256. Rustls is the preferred provider. The [design](../design.md) records the approved lifecycle.

The earlier external-PSK experiment explored recovery after loss of all Paths. Final ready Path loss now ends the Session. Stateful tickets meet the revised lifecycle and give each attempt a distinct public identity. Exhaustion delays new joins until a surviving Path delivers more tickets. Rustls consumes tickets at most once and the vendored server currently issues a batch on handshake completion. The proposed patch exposes issuance on a ready connection. [Rustls ticket emitter](../../../../../vendor/rustls/src/server/tls13.rs), [client ticket store](https://docs.rs/rustls/0.23.47/rustls/client/trait.ClientSessionStore.html)

## Algorithm and provider evidence

IANA assigns group 4588 to X25519MLKEM768 and cites RFC 10024. It assigns signature scheme 0x0905 to mldsa65. The registry cites the TLS ML-DSA document at draft version 06 and marks its recommendation field N. ML-DSA itself is standardized in FIPS 204, and RFC 9881 defines X.509 identifiers. Freeze the specific TLS signature encoding against its publication status when choosing the wire profile. Authenticate explicitly provisioned peer keys under logical role IDs, with the full credential path offering PQ authentication when a CA is used. [IANA TLS registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml), [TLS ML-DSA draft](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/), [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)

Rustls 0.23.47 includes hybrid group support, ML-DSA signing and signature verification in its aws-lc-rs provider. The bootstrap and resumed Path still require end-to-end verification on supported targets. [Provider](../../../../../vendor/rustls/src/crypto/aws_lc_rs/mod.rs), [signer](../../../../../vendor/rustls/src/crypto/aws_lc_rs/sign.rs)

## Local OpenSSL observations

These are two independent Unix-stream OpenSSL 4.1.0 CLI fixtures. Counts are the client-reported handshake bytes. Use them as starting points for transport limits. They exclude PathChord framing and supply no end-to-end PathChord or Rust measurements.

| Fixture | Client bytes read / written | Observed outcome |
| --- | --- | --- |
| Mutual ML-DSA-65 certificates, X25519MLKEM768, TLS_AES_256_GCM_SHA384 | 10,262 / 10,287 | Full handshake reported New and successful verification. The server required a client certificate. |
| Same server, stored TLS 1.3 stateful ticket, client certificate and private key omitted | 1,329 / 1,537 | Resumed with fresh hybrid key agreement. The server enabled two stateful tickets. |
| Certificate-free, ticket-free server, external random 32-byte PSK, X25519MLKEM768, TLS_AES_128_GCM_SHA256 | 1,313 / 1,554 each | Three consecutive connections with the same test PSK negotiated the hybrid group. The OpenSSL client reported Reused for each. |

The CLI observations used different cipher suites across fixtures. Validate both selected SHA-256 suites with mutual authentication and stateful resumption in the prototype. The external-PSK measurement remains a historical comparison.

## Prototype evidence needed

Measure carrier-to-first-admitted-byte p50/p95 under local and injected WAN delay, CPU per join, steady-state throughput and CPU per GiB. Exercise direct TLS records, refill on a resumed Path, unknown-ticket rejection, pipelined business and terminal cleanup racing join. Verify that repeated and parallel attempts never expose a reusable Session marker. [Implementation tasks](../tasks.md)
