# TLS v2 establishment and join vectors

Each suite has a bootstrap transcript, its issued NewSessionTicket, and the
transcript of a join that presented that ticket. The `aes128` files use
TLS_AES_128_GCM_SHA256 and the `chacha20` files use TLS_CHACHA20_POLY1305_SHA256.
[SHA-256 digests](SHA256SUMS) cover the complete contents of all six files.

Each binary contains TLS Handshake messages in transcript order, including
the one-byte type and three-byte big-endian length of each message. TLS record
headers, ChangeCipherSpec records and PathChord application data are excluded.
The bootstrap contains ClientHello, ServerHello, EncryptedExtensions,
CertificateRequest, server Certificate, server CertificateVerify, server
Finished, client Certificate, client CertificateVerify and client Finished.
The ticket file contains the post-handshake NewSessionTicket issued over that
connection. The join contains ClientHello, ServerHello, EncryptedExtensions,
server Finished and client Finished.

## Verification

Run the verifier from the repository root.

~~~sh
cargo test --locked -p pathchord-path --test tls_transcripts
~~~

For each suite the verifier decodes and re-encodes each message, preserving
the original ClientHello extension order. It checks the SHA-256 digests,
selected cipher suite, X25519MLKEM768 selection, offered ALPN, the resumed
PSK selection and the ticket identity in the join. It verifies both bootstrap
ML-DSA-65 CertificateVerify signatures over their respective transcript prefixes.

The following rejection vectors apply independently to both suites.

- **Bootstrap:** flip bit zero in the last byte of either CertificateVerify
  signature. Verification against the corresponding role certificate and
  original transcript prefix fails.
- **Join:** present the recorded join ClientHello to an Egress with an empty
  ticket store. Egress responds with the fatal `unknown_psk_identity` alert.
  The complete response record is `15 03 03 00 02 02 73`.

## Capture

In-memory PathChord peers using vendored Rustls completed one mutually
authenticated bootstrap and one resumed join per suite. The roles used
disposable ML-DSA-65 credentials. Egress opened the Session in its
SessionTicketStore, issued a ticket, and recovered the same Session binding
when the join consumed the ticket. Both peers verified Finished, and Egress
verified the resumption binder. During extraction the handshake traffic
secrets were used to authenticate and decrypt the TLS records and independently
verify both Finished MACs on each connection. The corpus contains the public
transcripts only. Fresh handshakes generate new randomness, signatures, keys
and tickets. The live test below exercises negotiation and resumption with
new credentials for each run.

~~~sh
cargo test --locked -p pathchord-path --lib authenticates_and_resumes_with_each_v2_cipher
~~~
