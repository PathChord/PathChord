# Configuration synchronization implementation tasks

## 1. Shared contracts and fixtures

- [ ] 1.1 Define versioned OpenAPI schemas, status codes, idempotency, paging, quotas and retry limits. Validate positive and negative requests against both host adapters before freezing limits.
- [ ] 1.2 Specify UUID allocation, commit references, revision ordering, atomic groups and checkpoint ancestry. Exercise an offline edit through publication, retry, rename and recovery without changing its logical identity.
- [ ] 1.3 Publish Rust and TypeScript JCS fixtures covering ordering, numbers, Unicode, YAML formatting and malformed inputs. Require identical canonical bytes and digests.
- [ ] 1.4 Define SSHSIG purposes, Merkle leaf and tree encoding, proof limits, checkpoint commitments and historical verification rules. Verify partial-view vectors independently with no hidden metadata in the exchange.
- [ ] 1.5 Inventory role fields and minimum compatible versions. Add a CI completeness check that fails for an unclassified field, variant or feature.

## 2. Server storage and API

Depends on the versioned envelopes and conditional write fixtures in phase 1.

- [ ] 2.1 Isolate shared Hono handlers, SQLite and D1 adapters, Web assets and schema migrations. Verify clean initialization, incompatible schema rejection and persistence after restart.
- [ ] 2.2 Implement Root bootstrap and optional default Namespace, scoped device Tokens and Admin-only invitation exchange. Test expiry, cancellation, parallel redemption, privilege escalation and credential redaction.
- [ ] 2.3 Enforce selectors on old and new metadata, history, diffs, proof delivery, exports and retries. Test hidden IDs, stale cursors, relabeling and revoked access.
- [ ] 2.4 Implement manifests, incremental views, pending alternatives, review outcomes and conditional commits. Inject partial writes and competing checkpoint updates on both stores and verify all-or-none results.
- [ ] 2.5 Implement retention overrides, quota accounting, pinning and forward-only restore. Exercise interrupted cleanup, pinned ancestry, missing bases, tombstone retention and permanent revocations.
- [ ] 2.6 Build the shared administration UI. Verify Root and scoped Token views, permission checks, invitations, quotas, history and backup actions without client-side trust authority.

## 3. Client trust and signing

Depends on phase 1. Use server fixtures until phase 2 is available.

- [ ] 3.1 Implement independent local anchors and unsigned operation. Verify initial fingerprint checks, Owner succession, optional Recovery Key supremacy and recovery with retained or removed Admins.
- [ ] 3.2 Integrate supported OpenSSH and encrypted key formats, generation, SSHSIG and Agent operations. Test accepted algorithms, RSA size floors, rejected algorithms and Agent refusal with no silent fallback.
- [ ] 3.3 Implement batch signing and scoped proof verification, including multiple signatures and separate historical policy. Test wrong purpose, issuer, scope, modified order, invalid proofs and authority escalation.
- [ ] 3.4 Persist verified checkpoint floors independently. Verify invitation baselines, parent conflicts, re-signing, rollback rejection and freeze on observed divergence across restarts.
- [ ] 3.5 Implement signer removal and compromise impact reports. Verify trusted history preservation, outstanding review blocks and batch reapproval or withdrawal after Owner recovery.
- [ ] 3.6 Schedule dependency advisory checks for Rust, TypeScript and signing integrations. Verify actionable reports and algorithm migration fixtures without claiming untested provider support.

## 4. Reconciliation and local workspaces

Depends on phases 1 and 3. Exercise integration against phase 2.

- [ ] 4.1 Implement per-source direction, filters, proxy routing and scheduling. Test five-minute defaults, startup, recovery, jitter, loop rejection, manual operation and no direct fallback.
- [ ] 4.2 Implement portable projection, per-class consent, reference and skip handling. Verify local secrets, preferences, subscription caches and host settings never escape and credential retargeting always prompts.
- [ ] 4.3 Implement compatibility selection and local-first dependency resolution. Test old clients, upgrades, explicit exclusions, restricted visibility, all three dependency policies and incomplete group isolation.
- [ ] 4.4 Implement ownership sharing, remembered bindings, UUID moves, three-way merge and tombstones. Exercise ambiguous renames, ordered changes, missing bases, removal versus editing and re-creation.
- [ ] 4.5 Integrate directory publication and managed persistence into normal validation. Inject crashes and file races, verify no duplicate declarations or partial activation, and distinguish restart-required results.
- [ ] 4.6 Implement one-way local YAML publishing and protected external workspace edits. Verify no echo, implicit signing, automatic deletion or dirty-file overwrite.
- [ ] 4.7 Persist offline commits and per-target queues. Verify cancellation, restart, fetch before push, destination choices, lost acknowledgements and re-signing after changed content.
- [ ] 4.8 Exercise Token loss, permission recovery, detachment defaults and independent YAML export. Verify retained local credentials, permanent denials and no implicit forwarding to another source.

## 5. Identity and client management

Depends on phase 3 authority checks and phase 4 source handling.

- [ ] 5.1 Integrate the public directory and source-aware grants into role-local stores. Test manual and signed onboarding in each direction, independent switches, multiple grant sources and forced disable.
- [ ] 5.2 Verify normal rotation, compromised-key replacement, source removal and permanent local/global revocation. Exercise last-grant Session closure, offline catch-up and revocation during configuration conflicts.
- [ ] 5.3 Implement typed control operations and full CLI management. Verify terminal QR, invitation files, manual entry, deep links, review, restore, migration and redaction.
- [ ] 5.4 Integrate desktop, Android and both role Web surfaces. Verify daily workflow parity, QR handoff, no arbitrary Web signing and caller capability checks.
- [ ] 5.5 Implement independent trust backup, damaged-store recovery and cross-host archive reconciliation. Simulate partial exports, stale history, conflicting old instances and missing credentials without trust reset.

## 6. Packaging and acceptance

Depends on integrated phases 2 through 5. Record each evidence category separately.

- [ ] 6.1 Build independent server CI, Nightly and sync-tag release workflows. Verify GHCR manifest architectures, stable tag isolation, Compose, Worker package, one-click entry, migrations and OpenAPI assets.
- [ ] 6.2 Run the repository Rust gates with separate CLI build, independent role builds and cross-role process tests. Verify no Node.js server dependency or regression in standalone traffic and enrollment.
- [ ] 6.3 Run local adapter, Worker emulator, Web and loopback tests. Record these separately from cloud, device and native validation.
- [ ] 6.4 Exercise native desktop and Android workflows, including independent Android review. Record actual OpenSSH, Bitwarden and 1Password Agent compatibility per tested host, including denied requests.
- [ ] 6.5 Exercise Docker on amd64 and arm64 hosts with persistent storage, HTTPS, upgrades and restore. Distinguish image builds from actual runtime checks.
- [ ] 6.6 Validate a deployed Worker and D1 through both deployment paths. Exercise competing writes, restricted sync, redeployment and recovery with live clients.
- [ ] 6.7 Migrate in both directions, reconstruct from surviving clients and verify offline service through outages. Record any unrecoverable history explicitly.
- [ ] 6.8 Reconcile detailed contracts, paired main specifications, design documents and guides at integration. Check bilingual identities, links, anchors, examples, Markdown, strict OpenSpec and whitespace. Record evidence in the implementation snapshot before considering archive.
