# Local workspaces and offline publication

## Ownership and persistence

Reuse the existing local resource stores without forcing migration. Put the dedicated sync database below the service data directory outside configuration discovery. Record source associations, merge bases, fetched Revisions and pending Commits, signatures, review status, applied versions, conflicts and the durable local outbox. Protect trusted checkpoints and permanent revocation evidence separately as described in [recovery](recovery.md).

| Mode | Active configuration | Editing |
| --- | --- | --- |
| `directory` | User YAML plus one materialized declaration per sync-owned or localized database resource | External editor, CLI or client |
| `managed` | Local resources combined with accepted database resources at graph construction | CLI or client, with explicit YAML export |

Default to `directory` when using a writable configuration directory. Use `managed` on Android and hosts without an appropriate writable tree. Keep the selected mode stable across permission failures. Preserve existing command-line and environment selection. A single selected user file stays read-only for configuration commands. Independently owned database resources remain editable through managed mode. Validate edits against the combined graph without modifying the selected file. Keep sync metadata, staging, old generations and private credentials outside the scanned tree. Store each shared identity once, respecting existing user declarations. Materialize local credential references using role-supported private bindings. A resource that cannot safely be expressed stays pending.

In the `synced/` workspace use one file per sync-owned resource at `<metadata.namespace>/<kind>/<metadata.name>.yaml`. Always include the namespace, even `default`. Map canonical kinds to stable lowercase kebab-case directories, for example `default/egress/hongkong.yaml` and `default/traffic-policy/balanced.yaml`. Record all contributing UUIDs in the database for a shared file. Move paths and references together on confirmed rename. Reject unsafe paths and collisions without overwriting files. User-maintained YAML may still contain multiple resources.

Check [explicit unlink decisions](#persistent-unlinking) first. If user YAML already carries matching content, keep it as the sole declaration and attach only eligible source UUIDs and versions in the database. On divergence show a conflict without touching the file. Transferring ownership to sync requires explicit approval and a validated handoff that removes the old declaration before activating the new one. If the user removes the declaration independently, retain pending source links and ask whether to transfer ownership or unlink. Do not recreate the resource automatically or propagate deletion. Recheck dependencies and grants for either decision.

Both modes use the same projection, trust, reconciliation and whole-graph validation. Directory startup reads the materialized configuration through normal discovery. It does not need a second copy of the same declarations from the database. Offline startup retains applicable identity and trust checks. Persist the distinction between user-authored and materialized Egress keys independently of editable file content. Enforce it on initial load, external edits, reload, localization and restart. Conversion changes resource ownership only. Never infer a Local grant from generated YAML or a missing provenance record. If provenance is uncertain, require independent confirmation before admission. Directly authored local declarations retain existing explicit enrollment semantics subject to forced disable and permanent revocation.

## Publication boundary

1. Download to staging in the sync database. Record the selected base and workspace file digests. Keep separate fetched, pending, locally applied and pushed states.
2. Resolve eligible changes as described in [resource reconciliation](resource-sync.md). Validate against local declarations, private bindings, references, ownership rules and any outstanding management overrides. Reject an invalid candidate before publishing.
3. For directory publication render the full affected set off-tree. Before touching live files, run directory discovery against the proposed combined tree, including unchanged user files. Enforce 1024 resource files, 4 MiB total and 16 directory levels. Report current and projected usage against each exceeded limit. Reject the candidate without altering the last good generation. Coordinate the daemon's writer and watcher with a durable publication journal, a generation marker and rollback copy. Recheck file digests before replacement. Abort on intervening editor changes, preserving both versions. Readers consume only a complete generation. Hold internal watcher events for the batch and reconcile any unrelated local edits afterwards. Debouncing alone cannot guarantee atomicity.
4. Record the generation and activate via normal reload or stage the complete restart-required candidate. Acknowledgement distinguishes persistence from activation. On interrupted publication recover the last complete generation or finish a verified complete batch before scanning. Preserve unresolved external edits for review. In managed mode commit candidates and provenance in a local transaction before activation.
5. Record generated file digests to suppress publication echoes. A later external edit is a new local change. Never treat changed bytes as an unchanged signed resource without checking canonical content.

## Local editing and release

| Operation | Effect |
| --- | --- |
| Apply | Validate local changes and apply normal live or restart rules without requiring a connection |
| Commit | Capture a validated selection with a unique Commit ID and base |
| Sign | Approve exact content using the authorized local signer, including offline review |
| Push | Submit proposals or request formal publication after reconciling with each target |

User-owned YAML may be a one-way publication source. Manual publication is available. Automatic commit and push after validation are opt-in and off by default. Downloads never rewrite these files. External edits to sync-owned declarations become uncommitted changes after local validation. They require explicit commit before any automatic push. File changes never trigger automatic signing. Both paths require explicit confirmation to propagate deletion. Observe the existing restart boundary even for uncommitted edits. Never carry signatures over changed content.

Configure `pull`, `push`, `bidirectional` or `manual` separately per source. A push-only publisher can check conditional remote heads without importing resources. A pull-only client cannot upload. Manual mode leaves transfer to an explicit request. Intersect direction, resource selection and Token rights. With one eligible destination follow its policy. With several require explicit selection, allow multiple targets and optionally remember the choice locally. Recheck rights at push time. Newly created resources use the same selection. Block automatic forwarding of downloaded changes between sources, including generated files and localized copies.

## Ownership-aware commands

Resolve ownership by configuration identity and stored provenance before editing. Show ownership, contributing sources and pending status in redacted views. Validate the complete graph. Refuse duplicate creation. Keep ordinary user files under existing editing rules. For sync-owned resources, `config patch` creates an uncommitted workspace edit. `config delete` requires explicit confirmation and stages a local deletion. Neither command signs or pushes. Explicit commit and confirmed deletion intent are required before publishing a tombstone.

Decide adoption by actual ownership. A user-owned declaration with sync associations remains eligible under ordinary directory adoption rules. Preserve those associations and provenance when moving it. Reject the entire `config adopt` or `--all-from` operation before moving any sync-owned declaration. Offer `sync localize` to convert the selected resource into a local database-owned resource with existing credential bindings. Remove its configuration sync associations without deleting remote resources, converting identity grants or clearing permanent denials. Keep a single local materialization in directory mode. Subsequent explicit adoption can transfer that declaration to `managed.yaml` under existing checks, preserving provenance. Do not auto-publish localized content.

### Editing after localization

After localization or retention on detach, route `config patch` and confirmed `config delete` to the local database owner without requiring adoption. Validate the complete candidate graph and local credential bindings before committing a local transaction. Preserve provenance and unlink decisions even on deletion. Neither action creates a sync edit, Commit, remote tombstone or grant, or releases queued work.

In managed mode leave any selected user file untouched. In directory mode use the publication journal to update or remove the sole materialized declaration with its database record as one recoverable operation. Dispatch external edits by actual ownership even when the file remains under `synced/`. After validation update the localized database and its single materialization under the same journal. Do not mark a sync change, enqueue a Commit or release held work. Recover a complete old or new state before loading after interruption. A validation failure preserves the previous accepted state. Normal reload and restart rules still apply.

## Persistent unlinking

Record each explicitly unlinked configuration pair `(Namespace UUID, Resource UUID)` in durable local state. Localization of a shared resource records all removed pairs. If a user removes a local declaration and chooses unlink, record the same decision. Commit the markers, ownership change and affected queue holds together before resuming workers. Preserve markers across restart, refresh, remote rename, local deletion, server migration and confirmed Epoch changes. Keep them out of synchronized data and migration archives.

Check markers before matching selectors, shared content, remembered destinations, dependency expansion or automatic publication. Do not relink, materialize, upload or silently allocate another UUID for the same unlinked association. A remote recreation with a different UUID goes through normal selection and conflict review. Only an explicit local `sync link` can clear a selected pair after rechecking source identity, permissions, differences, conflicts and dependencies. Other pairs remain unlinked. Permanent revocations continue independently.

Pause each affected unsent Commit as a whole, including submissions for review. Hold dependent work. Never split a signed batch or drop an unlinked member. Allow cancellation of unsent work or explicit reconstruction of remaining changes with validation and fresh signatures where required. A delivery already in flight or of uncertain outcome permits only receipt lookup, never retransmission of its body. Retain the evidence if lookup cannot settle it. Preserve accepted deliveries and let unrelated work continue. A rebind does not silently send held content.

### Restoring local decisions

Independently persist and back up ownership, explicit unlink decisions, affected Commit and dependency holds, delivery status and receipt evidence alongside the local trust backup. Record a common recovery generation. Keep this evidence device-local. Before full refresh or queue processing reconcile recovered decisions against the workspace and outbox. A stale backup or missing marker cannot establish consent. If continuity is uncertain, preserve independently valid local operation, suspend affected automatic association and upload, and require local review. Keep unknown deliveries restricted to receipt lookup. A review alone cannot clear a confirmed unlink.

### Unlink decisions after unrecoverable Genesis

When the original Genesis cannot be recovered, freeze the original source and keep its unlink markers, queue holds, permanent denials and valid local configuration. A new Namespace UUID requires separate enrollment, independent root confirmation and fresh review of recovered data. Never retarget the original delivery queue or transfer trust to the new Namespace.

Before activating recovered resources, review the local mapping from original Namespace and resource UUIDs to replacement pairs. Keep original markers intact. For each confirmed mapping of an unlinked resource, record an unlink for the replacement pair as well. This mapping preserves exclusions only. It creates no link, identity grant or upload permission. Hold ambiguous mappings for review without matching by name or content alone. Only an explicit `sync link` can subsequently restore a reviewed association.

## Concurrent edits and queues

Keep dirty files untouched when a remote update arrives. Store the update as pending and suspend only related groups. Allow explicit merge, commit or restore. Committing saves the local candidate for reconciliation before publication. Restore requires an explicit discard decision. Independent changes and permanent revocation processing continue.

Manual application of a pending proposal creates dirty workspace content with its Commit ID and original base. Neither applying nor storing that proposal advances a published Revision floor or trusted Checkpoint. When a different proposal becomes official, compare it against the dirty work using the retained base. Preserve the work until explicit resolution.

Allocate per-target resource and commit identifiers before signing. A second offline edit references its immediate unpublished parent by local commit ID. Deliver ancestors first. Track proposal receipts separately from formal versions keyed by Namespace UUID, Epoch and Revision. Preserve signed ancestry. Reconciliation that changes ancestry requires new signatures for affected signed descendants.

Keep enough local content, base evidence and audit history to recover dependent work after rejection or pruning of a remote parent. Pause affected descendants. After fetching the latest formal state, offer a reviewed replacement Commit with a new ID and parent. Revalidate, obtain any required fresh signatures and retain the original lineage for inspection. Never silently discard an offline edit or restore a rejected ancestor.

Persist offline commits, signatures and per-target push progress across restarts. Use client-generated unique IDs independently of server revisions. On reconnect fetch current state before pushing. Apply unlink and migration holds before any transfer. For eligible retries reuse the same request identity only for unchanged content. Before formal publication reconcile a stale base locally, validate the result and obtain new signatures for changed signed data or ancestry. A competing publication requires another fetch and review. Never force a push or rewrite published history. In a signed Namespace, publish the Revision and Checkpoint atomically against the verified current parent. Cancel unsent commits locally, identifying dependent queued commits that need reconciliation. Retain acknowledgements for already published targets. No branch management is required.

Each target is an independent transaction. Report one outcome per Namespace, including acceptance, pending review, failure and uncertain delivery. Return partial success when only some targets accept. Never roll back other targets. Retry only eligible unresolved targets after receipt reconciliation and permission checks. Unlinked pairs remain subject to receipt-only reconciliation. Cancellation removes only unsent work, preserving accepted results and unresolved delivery evidence.

## Detachment

Show configuration, authorization and dependency impact before explicit source removal. Preserve existing unlink decisions. Treat explicit localization during detach as unlinking the departing associations. Choose configuration and grants separately. Default to retaining configuration as local database-owned resources and dropping only the departing grant source. Preserve local credential bindings. Drop provenance that would allow future remote modification, preserve permanent revocations and suppress automatic export to other targets. Keep other owners intact. For directory operation retain a single materialized local representation where needed for normal discovery. Never duplicate it on database loading. Offer separate explicit YAML export. Validate the resulting graph before applying destructive choices.

Token expiry, revocation, reduced access, unavailable servers and missing remote Namespaces do not invoke detachment. Retain local content, pause affected transfers and expose cleanup or localization. Recheck versions and reconcile when rights return without overriding explicit unlink decisions.
