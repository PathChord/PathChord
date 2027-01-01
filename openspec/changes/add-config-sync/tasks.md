# Configuration synchronization implementation tasks

## 1. Shared contracts and fixtures

- [x] 1.1 Define versioned OpenAPI schemas, status codes, idempotency, paging, quotas and retry limits. Validate positive and negative fixtures against the draft schema. Defer final bounds to both host adapters in phase 2.
- [x] 1.2 Specify UUID allocation, commit references, Epoch-scoped Revision ordering, atomic groups and checkpoint ancestry. Exercise offline creation and two signed descendants through receipt assignment, retry, rename and recovery. Reject invalid parents and hold descendants of cancelled work.
- [x] 1.3 Publish Rust and TypeScript JCS fixtures covering ordering, numbers, Unicode, YAML formatting and malformed inputs. Require identical canonical bytes and digests.
- [x] 1.4 Define SSHSIG purposes, Merkle leaf and tree encoding, proof limits, checkpoint commitments and historical verification rules. Verify a filtered object with authored cross-scope references and necessary proof structure intact. Reject supplementary hidden manifests, labels or statistics.
- [x] 1.5 Inventory role fields and minimum compatible versions. Add a CI completeness check that fails for an unclassified field, variant or feature.
- [x] 1.6 Freeze distinct Commit, Epoch-scoped Revision and Checkpoint fixtures. Verify that draft creation, local review, signatures and rejection allocate no formal number and that an explicit unsigned publication still requires recipient review.
- [x] 1.7 Define Genesis fixtures for empty and populated unsigned heads. Verify separate first Owner statements bind the Epoch, baseline, candidate and proposed keys without a parent Checkpoint or retroactive endorsement.

## 2. Server storage and API

Depends on the versioned envelopes and conditional write fixtures in phase 1.

- [x] 2.1 Isolate shared Hono handlers, SQLite and D1 adapters, Web assets and schema migrations. Verify clean initialization, incompatible schema rejection and persistence after restart. Exercise phase 1 fixtures on both adapters before freezing shared limits.
- [x] 2.2 Implement Root bootstrap and optional default Namespace, scoped device Tokens and Admin-only invitation exchange. Test expiry, cancellation, parallel redemption, privilege escalation, credential redaction and known versus unverified invitation baselines.
- [x] 2.3 Enforce selectors on old and new metadata, history, diffs, proof delivery, exports and retries. Test hidden IDs, stale cursors, relabeling and revoked access.
- [x] 2.4 Implement manifests, incremental views, pending alternatives, review outcomes and conditional commits. Inject partial writes and competing publication requests on both stores and verify all-or-none results.
- [x] 2.5 Implement retention overrides, quota accounting, pinning and forward-only restore. Exercise interrupted cleanup, pinned ancestry, missing bases, tombstones and signed versus unsigned restoration.
- [x] 2.6 Build the shared administration UI. Verify Root and scoped Token views, permission checks, invitations, quotas, history and backup actions without client-side trust authority.
- [x] 2.7 Serve a separate minimal permanent revocation directory to every valid reader. Test relabeling, empty resource scopes, unchanged manifests, expired Tokens and ordinary grant removals.
- [x] 2.8 Reserve capacity for permanent revocations and trust recovery on both hosts. Fill ordinary storage, then exhaust the reserve and verify atomic rejection, alerts and no false acknowledgement.
- [x] 2.9 Commit each signed Revision with its matching Checkpoint, receipt and evidence, including explicit signed repair against the observed storage tip. Race competing recoveries and verify preserved anomalies, audit evidence and no server trust decision.
- [x] 2.10 Race formal publications against the same head on both hosts. Verify a single winner, stable retry receipts, strictly increasing allocation after pruning and no force or rewrite path.
- [x] 2.11 Compare the same visible object when a second member is hidden by the Token or by a client filter. Verify the authorized-group truncation indicator across page boundaries and no extra disclosure.
- [x] 2.12 Race non-reserving candidates on both adapters. Interrupt before and after commit, reject missing or late Checkpoints, verify no allocation on failure, and recover the complete durable result by receipt without resending content.
- [x] 2.13 Test restricted and full-scope Admin boundaries on both adapters. Deny global actions even for an all-matching selector. Verify narrower direct and invited delegation, revocation of issued Tokens, unrelated Token isolation and enforcement on redemption.
- [x] 2.14 Race initialization against another Owner and an unsigned publication. Inject failure before commit and lose a successful reply. Verify mode and evidence atomicity, unchanged allocation on failure, stable retries and rejection of stale unsigned writes and downgrade attempts.
- [x] 2.15 Exercise full-scope independent issuance and restricted multi-level delegation on both stores. Verify expiry ceilings, unbounded chains, narrowing without automatic restoration, reclassification and invitation rechecks after expiry, reset or scope changes.
- [x] 2.16 Race redemption and issuance against revocation. Verify dependent cascades, independent children surviving routine resets, explicit historical subtree revocation, scoped previews and redacted audit across restart.
- [x] 2.17 Verify the Web console distinguishes mandatory and optional cascade effects and shows only permitted lineage. Check that loss of API access preserves already valid local configuration and grants.

## 3. Client trust and signing

Depends on phase 1. Use server fixtures until phase 2 is available.

- [x] 3.1 Implement independent local anchors and unsigned operation. Verify initial fingerprint checks, Owner succession, optional Recovery Key supremacy and recovery with retained or removed Admins.
- [x] 3.2 Integrate supported OpenSSH and encrypted key formats, generation, SSHSIG and Agent operations. Test accepted algorithms, RSA size floors, rejected algorithms and Agent refusal with no silent fallback.
- [x] 3.3 Implement batch signing and scoped proof verification, including multiple signatures and separate historical policy. Test wrong purpose, issuer, scope, modified order, invalid proofs and authority escalation.
- [x] 3.4 Persist verified checkpoint floors independently. Verify invitation baselines, parent conflicts, re-signing, rollback rejection and freeze on observed divergence across restarts.
- [x] 3.5 Implement signer removal and compromise impact reports. Verify trusted history preservation, outstanding review blocks and batch reapproval or withdrawal after Owner recovery.
- [x] 3.6 Schedule dependency advisory checks for Rust, TypeScript and signing integrations. Verify actionable reports and algorithm migration fixtures without claiming untested provider support.
- [x] 3.7 Verify invalid-tip recovery from the last trusted parent, refusal of ordinary fork resolution and independent client resumption. Confirm both automatic publication and application pause without interrupting existing operation.
- [x] 3.8 Race a new revocation against the manifest fetch. Require verified coverage through the candidate Checkpoint before new automatic trust and keep existing eligible operation available.
- [x] 3.9 Exercise disaster recovery with two accepted forks and one unknown head. Verify explicit reconciliation, a higher formal Revision, all permanent denials, branch-specific confirmation and preserved pending work.
- [x] 3.10 Compare verified complete migration with incomplete reconstruction. Recover from A/100 into B/101, then introduce late A/101. Verify per-device Epoch confirmation, preserved trust, mappings, denials and unlink decisions, stale request rejection and no numeric cross-Epoch ordering.
- [x] 3.11 Exercise unsigned recovery with a full-scope Namespace Admin Token, rejected restricted and non-admin attempts and two devices making different decisions. Keep pending devices operational, require independent review of remote reports and install no signer.
- [x] 3.12 Exercise Genesis with missing API or signing authority, deferred confirmation and later device bootstrap. Preserve prior grants, denials, drafts and unsigned history. Sign a subset individually and in batches and verify only reviewed content becomes eligible.
- [x] 3.13 Test valid plus invalid signatures on both statements independently, including Genesis and recovery. Require diagnostic-only treatment of extras and block trusted acceptance if either statement lacks authorized approval.
- [x] 3.14 Distinguish failed initialization, deferred confirmation, missing evidence and invalid committed Genesis. Restore an identical trusted original without changing heads. Reject regenerated evidence, even under the same Owner, and preserve audit on interrupted repair.
- [x] 3.15 Fetch minimal evidence after Owner rotation with no visible ordinary resources. Test access loss between pages, missing links, permanent revocation verification and absence of hidden resource or administrator metadata.

## 4. Reconciliation and local workspaces

Depends on phases 1 and 3. Exercise integration against phase 2.

- [x] 4.1 Implement per-source direction, filters, proxy routing and scheduling. Test five-minute defaults, startup, recovery, jitter, loop rejection, manual operation and no direct fallback.
- [x] 4.2 Implement portable projection, per-class consent, reference and skip handling. Verify local secrets, preferences, subscription caches and host settings never escape and credential retargeting always prompts.
- [x] 4.3 Implement compatibility selection and local-first dependency resolution. Test old clients, upgrades, explicit exclusions, restricted views and all three dependency policies. Forbid mixed A2/B1 fallback, respect every floor and let independent groups advance.
- [x] 4.4 Implement ownership sharing, remembered bindings, UUID moves, three-way merge and tombstones. Exercise ambiguous renames, ordered changes, missing bases, removal versus editing and re-creation.
- [x] 4.5 Integrate directory publication and managed persistence into normal validation. Verify one file per effective key including the default directory, shared UUID mappings and dirty-group isolation. Inject crashes and file races and distinguish staged changes from activation.
- [x] 4.6 Implement one-way local YAML publishing and protected external workspace edits. Verify no echo, implicit signing, automatic deletion or dirty-file overwrite.
- [x] 4.7 Persist offline commits and per-target queues. Verify cancellation, restart, fetch before push, destination choices, lost acknowledgements and re-signing after changed content.
- [x] 4.8 Exercise Token loss, permission recovery, detachment defaults and independent YAML export. Verify retained local credentials, permanent denials and no implicit forwarding to another source.
- [x] 4.9 Verify Subscription consent covers the entire definition, including authentication. With sharing off, assert no placeholder, metadata or tombstone. With sharing on, check local credential handling and exclusion of cached nodes.
- [x] 4.10 Simulate three destinations with success, refusal and lost reply. Verify nonzero partial CLI status, independent review state, safe retry and no rollback of accepted work.
- [x] 4.11 Test identical user and remote YAML, divergence and removal of the local carrier. Require a single declaration, explicit transfer or unlink and no implicit file recreation or trust.
- [x] 4.12 Preflight projected file count, bytes and depth with existing user files. Verify boundary values, overflow diagnostics, unchanged live files and restartability.
- [x] 4.13 Apply a pending proposal locally, publish its competitor and reconcile without advancing the formal floor. Remove an offline parent, rebuild the chain locally and verify retained evidence, graph validation and renewed signatures.
- [x] 4.14 Localize one member of an unsent multi-resource Commit and repeat with a lost acknowledgement. Assert whole-Commit holds, receipt-only lookup and no automatic release after manual link. Verify unrelated targets progress.
- [x] 4.15 Exercise refresh, rename, local deletion, migration and Epoch transition with an explicit unlink. Test a new UUID collision and verify only a reviewed link clears the selected marker.
- [x] 4.16 Patch and delete localized database-owned resources in managed and directory modes, including interruption during materialization. Require no adoption, user-file changes, synchronization submissions or loss of unlink decisions.
- [x] 4.17 Edit localized YAML externally, restart and verify its local database transaction, sole materialization, unlink decisions and absence of uncommitted sync changes, signatures or delivery.

## 5. Identity and client management

Depends on phase 3 authority checks and phase 4 source handling.

- [x] 5.1 Integrate the public directory and source-aware grants into role-local stores. Test manual and signed onboarding in each direction, independent switches, multiple grant sources and forced disable.
- [x] 5.2 Verify normal rotation, compromised-key replacement, source removal and permanent local/global revocation. Exercise last-grant Session closure, offline catch-up and revocation during configuration conflicts.
- [x] 5.3 Implement typed control operations and full CLI management. Verify terminal QR, invitation files, manual entry, deep links, review, restore, migration and redaction.
- [x] 5.4 Integrate desktop, Android and both role Web surfaces. Verify daily workflow parity, QR handoff, no arbitrary Web signing and caller capability checks.
- [x] 5.5 Implement independent trust backup, damaged-store recovery and cross-host archive reconciliation. Simulate partial exports, stale history, conflicting old instances and missing credentials without trust reset.
- [x] 5.6 Migrate legacy grants to Local. Compare remove-source, disable, revoke and delete across restart. Check same-ID key conflicts, terminal local denial and explicit-only remote propagation.
- [x] 5.7 Exercise both Egress fingerprints with local and generated YAML through detach, localization, reload, lost provenance and restart. Verify immediate connection cleanup and no implicit grant.
- [x] 5.8 Check local operation permissions and generation conflicts. Interrupt detach between stores and verify recoverable receipts without reviving revoked grants. Reject mismatched invitations and redirected terminal QR before disclosure.
- [x] 5.9 Migrate an active source with sensitive queued commits. Verify retained Namespace decisions, a new Token, explicit endpoint and network approval, and renewed consent for uploads and each automation before queue resumption.
- [x] 5.10 Test device-wide revoke and targeted revoke-key with both primary and staged keys, generation races and old revoked records. Verify no automatic promotion or remote propagation and durable fingerprint denials after deletion.
- [x] 5.11 Exercise create, view, validate, patch, confirmed delete and single and batch adopt by ownership. Verify localize preserves local credentials without granting trust, then verify eligible adoption and no duplicate files.
- [x] 5.12 Test actor-bound preview_id replay and stale or mismatched cross-store generations using the existing single expectation. Verify no partial writes on conflict and recovery after interruption.
- [x] 5.13 Modify files, including membership, between preview and execution before reload and during pending restart. Require conflict with unchanged runtime generations, no partial mutation and idempotent response to an already committed retry.
- [x] 5.14 Adopt eligible user YAML with remote associations and reject direct sync-owned adoption. With a single read-only file selected, edit a managed database resource without modifying the file.
- [x] 5.15 Inspect outbound requests before migration review. Block drafts, attachments, signatures, retries and manual pushes. Permit only necessary checks and body-free receipt lookup. Verify archive consent cannot release the queue.
- [x] 5.16 Restore an older workspace after unlinking and losing a receipt. Verify independent ownership and hold recovery, receipt-only checks, no silent association or replay and manual review on incomplete evidence.
- [x] 5.17 Reconstruct identical Resource UUIDs and payloads at A/101 and B/101. Preserve both histories and their distinct receipts, signatures and Checkpoints. Retain conflicting same-version evidence for review.
- [x] 5.18 Check sync.initialize_signing registration, denial of either missing local capability, remote scope, Owner approval, stale previews, authorized retries, redaction and audit across management surfaces.
- [x] 5.19 Freeze an unrecoverable Namespace during a queued publication. Verify restart and protected export, then initialize a new UUID. Exercise fresh review, preserved configuration, permanent denials, mapped local exclusions, ambiguous mappings and no inherited trust or automatic retry.

## 6. Packaging and acceptance

Depends on integrated phases 2 through 5. Record each evidence category separately.

- [ ] 6.1 Build independent server CI, Nightly and sync-tag release workflows. Verify GHCR manifest architectures, stable tag isolation, Compose, Worker package, one-click entry, migrations and OpenAPI assets.
- [x] 6.2 Run the repository Rust gates with separate CLI build, independent role builds and cross-role process tests. Verify no Node.js server dependency or regression in standalone traffic and enrollment.
- [x] 6.3 Run local adapter, Worker emulator, Web and loopback tests. Record these separately from cloud, device and native validation.
- [ ] 6.4 Exercise native desktop and Android workflows, including independent Android review. Record actual OpenSSH, Bitwarden and 1Password Agent compatibility per tested host, including denied requests.
- [x] 6.5 Exercise Docker on amd64 and arm64 hosts with persistent storage, HTTPS, upgrades and restore. Distinguish image builds from actual runtime checks.
- [ ] 6.6 Validate a deployed Worker and D1 through both deployment paths. Exercise competing writes, restricted sync, redeployment and recovery with live clients.
- [x] 6.7 Migrate complete archives in both directions. Test export and pre-transfer cancellation with sensitive history, exclusion of local secrets, rejection of selective import, preservation of Revision floors and independent client consent. Reconstruct separately from surviving clients and verify offline service through outages. Record any unrecoverable history explicitly.
- [x] 6.8 Reconcile detailed contracts, paired main specifications, design documents and guides at integration. Check bilingual identities, links, anchors, examples, Markdown, strict OpenSpec and whitespace. Record evidence in the implementation snapshot before considering archive.

## 7. Runtime integration checks

- [x] 7.1 Connect source scheduling to role lifetimes. Verify manual isolation, startup, network recovery, backoff, cancellation during migration and repeated HTTPS reads without automatic publication.
- [x] 7.2 Reconcile approved workspace generations with role activation, including restart-only changes and managed storage.
- [x] 7.3 Bind private credentials through the role provider. Verify missing references, reuse confirmation, rollback and non-disclosure.
- [x] 7.4 Rotate the instance-issued Namespace administrator with a conditional transaction. Check replay, concurrent resets, signing continuity, independent grants and pending invitations.
- [ ] 7.5 Exercise explicit cross-host recovery cutover and large-store limits with retained evidence.
- [ ] 7.6 Integrate Epoch recovery with durable authority and history checks.
