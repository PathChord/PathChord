# Tasks

## 1. Wire format and authority

- [x] 1.1 Define segmented recovery schemas, negotiated limits and canonical statement encoding. Compare Rust and TypeScript vectors for empty, odd and multi-page manifests.
- [x] 1.2 Implement bounded membership proofs and signature verification. Reject swapped segments, wrong purposes, omitted denials and a changed reviewed digest.
- [x] 1.3 Verify legacy single-request recovery stays byte-compatible and unsupported clients fail closed without partial upload.

## 2. Storage and recovery

- [ ] 2.1 Add resumable staging on both adapters. Verify quota accounting, conflicting retries, expiry, cancellation and abandoned data reclamation.
- [ ] 2.2 Validate complete predecessor and resource coverage across segment boundaries. Reject repeated UUIDs, missing tombstones and incomplete atomic groups.
- [ ] 2.3 Publish the prepared generation, receipt and audit atomically. Inject failures around the visibility switch and race finalization with access loss and concurrent publication.
- [ ] 2.4 Extend history, scoped reads and archive codecs. Round-trip signed and unsigned multi-Epoch backups without hidden metadata or lost old receipts.

## 3. Load and compatibility

- [ ] 3.1 In QEMU exercise exactly 1 MiB, one byte over, 1,024 and 1,025 changes, and one oversized leaf. Measure peak memory, request counts and restart progress separately for SQLite and emulated D1.
- [ ] 3.2 Measure deployed Worker limits with an authorized disposable D1 database and record results separately from emulation.

## 4. Integration evidence

- [ ] 4.1 Reconcile the detailed contract and paired main specs, architecture and operator guides. Record implementation evidence. Check bilingual identities, local links, anchors, examples, Markdown, strict OpenSpec and whitespace.
