# Tasks

## 1. Retirement boundary

- [x] 1.1 Inventory Namespace-owned tables and implement the retirement ledger migration. Verify upgrade rollback and unchanged unrelated rows on SQLite and Miniflare D1.
- [x] 1.2 Mount Root DELETE and bind the inventory ETag and request identity. Test invalid credentials, missing and stale conditions, frozen state, duplicate requests and UUID reuse.
- [ ] 1.3 Fence read and write paths including concurrent publication, invite redemption, archive reads and staged activation. Assert only one winning generation.

## 2. Cleanup and operator review

- [ ] 2.1 Implement bounded cleanup and restart recovery. Interrupt each batch and verify no private records remain after completion, with only the minimal retirement evidence retained.
- [ ] 2.2 Add the Root console preview and explicit UUID confirmation. Test cancellation, stale preview and lost response with disposable Namespaces in QEMU.
- [ ] 2.3 Verify a disconnected client preserves local configuration and permanent denials after remote removal. Confirm other bindings continue syncing.

## 3. Integration evidence

- [ ] 3.1 Reconcile the detailed contract and paired main specs, architecture and operator guides. Record implementation evidence. Check bilingual identities, local links, anchors, examples, Markdown, strict OpenSpec and whitespace.
