# Tasks

## 1. Recovery decisions

- [x] 1.1 Define role-local review and confirmation payloads against existing recovery fixtures. Verify capability denial, redaction and actor-bound replay before any state change.
- [x] 1.2 Build the review model for verified Epoch changes, exact Genesis repair and new UUID enrollment. Check missing heads, unresolved mappings and permanent denials.
- [ ] 1.3 Journal trust, ownership, binding and queue decisions. Interrupt between owner commits and verify restart either completes the reviewed decision once or keeps delivery paused.

## 2. Client workflows

- [ ] 2.1 Expose inspect, defer, confirm and resume through pathchordctl. Exercise stale generations and receipt-only lookup using isolated QEMU fixtures.
- [ ] 2.2 Add desktop review and recovery controls. Test a superseded preview, external read-only attachment and restart without a second approval.
- [ ] 2.3 Implement independent Android recovery. Test process recreation, VPN continuity and refusal of inherited grants in the emulator. Record physical-device evidence separately.
- [ ] 2.4 Exercise two devices accepting and deferring the same recovery. Verify a held old-Epoch Commit is never silently retransmitted.

## 3. Integration evidence

- [ ] 3.1 Reconcile the detailed contract and paired main specs, architecture and operator guides. Record implementation evidence. Check bilingual identities, local links, anchors, examples, Markdown, strict OpenSpec and whitespace.
