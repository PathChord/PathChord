# Tasks

## 1. Handoff state and endpoints

- [x] 1.1 Define OpenAPI handoff requests, receipts, capabilities and compatibility negotiation. Verify malformed inputs and unauthorized operations fail before staging.
- [x] 1.2 Persist reversible preparation and a durable source seal on both adapters. Race sealing against grants, proposals, retention and writes and verify restart keeps the fence.
- [x] 1.3 Implement target activation, inspection and cancellation against exact commitments. Test consumed reservations, replay and lost replies without advancing the Revision.

## 2. Operator coordination

- [ ] 2.1 Integrate transfer and comparison tools with a restartable operator journal. Verify separate credentials, no redirects, pre-transfer cancellation and redaction.
- [ ] 2.2 Exercise both adapter directions in QEMU with partitions before and after activation. Assert the old writer cannot resume while the outcome is uncertain.
- [ ] 2.3 Test unavailable source recovery with an independently reviewed recovery record. Refuse ordinary handoff without seal evidence and verify separate device consent.

## 3. Integration evidence

- [ ] 3.1 Reconcile the detailed contract and paired main specs, architecture and operator guides. Record implementation evidence. Check bilingual identities, local links, anchors, examples, Markdown, strict OpenSpec and whitespace.
