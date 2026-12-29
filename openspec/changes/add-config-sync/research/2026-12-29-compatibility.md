# Interoperability and advisory evidence

Reviewed 2026-12-29. These observations inform design choices and future validation. They provide no evidence of a deployed service or tested signer.

## Canonical data and signing

- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html) specifies JCS canonicalization over constrained JSON. Cross-language fixtures should cover ordering, Unicode, numeric boundaries, duplicate member rejection and ordered arrays.
- [OpenSSH SSHSIG format](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig) defines a signature namespace and message hashing. Separate the management purposes from each other and from the storage Namespace identifier.
- [OpenSSH release notes](https://www.openssh.org/releasenotes.html) for 10.7 on 2026-12-28 distinguish SSH client multiplexing issues from Agent hardening. Limit the client integration to local signing and verify refusal, key selection and prompts on actual providers.
- [RustSec RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html), updated 2026-11-08, lists the patched RustCrypto rsa range as 0.10.0 or later. Check direct and transitive dependencies against current advisories when selecting and releasing a signing backend.
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), published October 2026, describes migration to post-quantum standards. Keep historical verification separate from new signature generation and permit overlapping evidence. No post-quantum interoperability is claimed.

## Hosting

[Cloudflare D1 read replication](https://developers.cloudflare.com/d1/best-practices/read-replication/) describes optional replicas and the Sessions API. A globally deployed Worker alone does not establish independent writable replicas or a portable backup. Validate precondition races on the actual D1 deployment and retain explicit archive recovery.
