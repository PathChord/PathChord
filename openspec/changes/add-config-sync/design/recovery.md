# Backup, migration and local recovery

## Portable archives

A portable backup contains the complete retained Namespace. Record the UUID, signing mode, Genesis and evidence of its unsigned predecessor when applicable, active Epoch, retained Epoch transitions, highest allocated Revision per Epoch, formal head, publication and retry receipts, resource UUIDs, payloads and history, base links, pins, pending Commits and review decisions, tombstones, public identities, grants, permanent revocations, administrator transitions, signatures, proofs, Checkpoints and recovery audit. Preserve immutable content and distinguish unavailable history already pruned under retention from an incomplete export.

Exclude service API Tokens and their verifiers, invitation secrets, private keys, local settings and host bindings. Shared subscriptions and proxy authentication data can remain in current, pinned, pending or historical content. A scoped resource export is ineligible for backup import. There is no selective migration. Independent client reconstruction remains a separate disaster recovery operation.

## Planned migration

1. Require a full-scope Namespace Admin Token at the source. Before export disclose the sensitive categories and warn that the archive may include old credentials and pending submissions. Require explicit operator confirmation. Quiesce publication, record the last trusted Checkpoint when present and capture a consistent full archive. Preserve local outboxes independently.
2. Require a full-scope Namespace Admin Token at the destination. Before transferring any archive bytes, identify the target and repeat the sensitive-data warning on the sending side. Require separate explicit confirmation. Declining cancels the whole transfer. Never send a partial substitute. Validate the complete manifest, continuity, signatures where present, UUID, references and digests in isolated staging. Keep unverifiable records for review and block conflicting activation. Preserve Genesis and the trust chain. Reject an unsigned archive over an already signed Namespace, even after a Token reset.
3. Pause each local queue before changing its destination. Confirm the new HTTPS origin and network mode, obtain a fresh Token and compare the Namespace UUID and trusted history. Switch the active binding explicitly. Never send old access or proxy credentials to the new server.
4. Preserve the original Epoch and restore its Revision high-water mark before permitting ordinary writes. If the final history cannot be established, stop normal cutover and follow disaster recovery. Investigate later evidence from the old server before resuming. Reconcile queued work under the independent client policy below. An old backup alone cannot establish current authority. No automatic failover, redirect or mirroring is allowed.

## Local migration review

A matching UUID alone cannot authorize data disclosure. Treat a change of active server as a local migration even when displayed names match. Preserve local decisions from the device's own store. A server archive cannot supply local policy. Keep unsigned Namespaces on manual review.

| State | On confirmed migration of the same Namespace |
| --- | --- |
| Identity and trust | Retain verified Owner, Admin and Recovery history, grants and provenance, permanent denials, checkpoint and resource floors |
| Local policy | Retain trust switches for enrollment, replacement and revocation, forced disables, resource and dependency filters, conflict bindings and remembered target choices |
| Work | Retain resource UUID mappings, explicit unlink records, dirty edits, unsent commits and delivery receipts. Keep this destination paused |
| Server access | Confirm the new address and network mode, reissue the Token, and require explicit new proxy credential binding if needed |
| Disclosure and automation | Independently reconfirm sensitive upload classes, including whole subscriptions, automatic commit, automatic push and automatic signing |

Show these decisions together with the effective new Token scope. The archive confirmation covers only that single transfer. Until separate device review is complete, preserve local operation and pause automatic commit and signing for the destination. Block every outbound resource payload, including draft uploads, attachments, signatures, manual pushes and retries. Permit only endpoint checks, necessary history and revocation reads and receipt queries without a resource body over approved transport. Never retransmit to settle an unknown delivery. A declined permission stays off. Before release fetch the target state, check revocations, reauthorize and reproject queued changes against the new policy. Hold incompatible items for review. Changed content needs a new commit and fresh signing for trusted publication. Never replay an old upload verbatim merely because it was previously approved. Do not disturb unrelated targets.

## Genesis recovery

Use this procedure only for a committed initialization with no trusted parent. A failed transaction, missing proof or an undecided fingerprint prompt follows the [initial verification outcomes](signing-and-trust.md#initial-verification-outcomes). Keep device-local operation available while investigating. Never automatically reinitialize or switch to unsigned mode.

1. Preserve the suspect record and audit evidence. A full-scope Namespace administrator coordinates recovery through a trusted client. Compare independent copies from a trusted device or backup with evidence of the original committed publication. A server claim, matching display name or new signature by the same key alone is insufficient.
2. Require the **exact original signed initialization Commit and Genesis Checkpoint**, including original identifiers, signed bytes, signature evidence, roots, Epoch, previous unsigned head or empty baseline, Revision and publication references. Verify both first Owner approvals and compare with independently retained original evidence. A regenerated, re-signed or modified record is ineligible. Treat disagreement or unprovable identity as unresolved.
3. When an identical valid original exists, repair only its damaged storage under a conditional check of the observed state. Preserve the previous evidence and repair audit, signed mode, identifiers, heads, later history and all denials. Never allocate a new Revision, change Epoch or replace authority during this repair. On a race or interrupted write refuse partial repair and reassess. Verify the restored chain through the current head on each device before resuming. Local fingerprint confirmation still applies.

## Unrecoverable Genesis

If independent review cannot establish and restore a valid identical original, a full-scope administrator freezes the old Namespace. Retain the original UUID, signed state, anomalous records and audit. Stop ordinary mutations, queued submissions and trusted publication. Allow authorized inspection and protected export of recoverable evidence. Neither a Root reset, replacement Owner, Recovery Key, Epoch change nor an old unsigned archive can reset that trust root. Frozen status must survive restart. A client retains its pause even if a server later advertises a different root under the same UUID.

Provision a **new Namespace UUID** through normal instance administration. Establish a fresh Owner and optional Recovery Key with the [Genesis transaction](sync-protocol.md#genesis-transaction) and issue new credentials. Each device independently confirms the new roots. Review salvaged content locally before deliberately publishing it under the new identity. Old signatures, grants, Tokens and receipts convey no authority there. This is separate from a complete same-UUID migration. Apply archive sensitivity and destination review rules before transfer.

Preserve valid local configuration, permanent denials at their existing scope, explicit unlink decisions, held work and uncertain receipts. Follow the [local exclusion mapping](local-workspace.md#unlink-decisions-after-unrecoverable-genesis) for recovered resources. Carry denials forward for explicitly mapped restored identities without widening unrelated scopes. If attribution is uncertain, hold the affected association or admission for review. Never automatically replay an old queue or infer a link from matching content. Recovered data needs fresh review even when a device already operates from its local copy.

## Epoch selection

The first formal history has a unique Epoch. Preserve it across normal operation, restarts and complete migrations. Freezing the previous writer and establishing a consistent final publication head permit continued numbering. An older archive or a maximum reported by a subset of devices cannot by itself establish that no later Revision exists.

Only disaster recovery with incomplete history creates a fresh unique Epoch. For a signed Namespace this requires a verifiable original trust root. An unrecoverable Genesis requires a new UUID instead. Retain the Namespace UUID, resource UUIDs and associations, explicit unlink records, local trust and grants, and all verified permanent denials at their original scopes. Preserve old evidence under its original Epoch. Start the recovery publication above the highest known Revision. If a previously unseen old Revision has the same number, its Epoch distinguishes it. A late device reports its divergent history for review without overwriting the recovered state.

Require explicit confirmation on every device before switching Epoch, even on the selected history and even with a trusted signature. Until confirmation, keep its current valid local operation and pause this source. Record the accepted transition and preserve old floors. Refresh the authorized baseline under the new Epoch and reconcile outstanding work against it. Invalidate old cursors and previews. Retain old receipts for status checks. Never replay an old write, discard a local denial or silently relink a resource.

## Divergent formal history

A stale conditional update is an ordinary conflict. A failed Genesis follows [Genesis recovery](#genesis-recovery). A required statement without a valid authorized signature and with a known trusted parent can use [checkpoint recovery](signing-and-trust.md#checkpoint-recovery). Divergent accepted histories require disaster recovery. No force push or ordinary retry can switch histories.

1. Require a full-scope Namespace Admin Token to initiate recovery or change Epoch. A restricted administrator can contribute scoped evidence only. Freeze affected automatic application and publication. Preserve local edits, receipts and pending work. Collect the known heads and evidence. Determine whether the [existing Epoch can continue](#epoch-selection).
2. Resolve differences locally. Record the original versions, selected continuation, covered divergent heads, evidence, known gaps and unresolved differences. Never choose a history solely by time or number. Preserve unmerged edits for review and all verified permanent revocations. Validate the recovered state.
3. Publish the recovery decision conditionally above all known formal Revisions. Preserve the audit and all preceding records. A concurrent change requires fresh review. The result has one continuation. References to other histories are evidence of reconciliation, never ordinary merge parents.
4. Follow the applicable acceptance rules below before resuming. A device with an omitted divergent head, unresolved authority or refused confirmation keeps its baseline and pauses the source for further review. Subsequent publications follow the normal linear protocol.

### Signed recovery

In addition to full-scope API permission, require authorized signatures for every affected operation. Publish the signed recovery Commit, Revision, signed Checkpoint and recovery evidence atomically. Each device verifies the record, continuity, covered heads and preservation of denials. A device on another covered history must explicitly accept the transition locally. Normal continuity checks suffice on the selected history only when the Epoch is unchanged. Recovery never converts a signed Namespace into an unsigned one.

### Unsigned recovery

A full-scope Namespace Admin Token holder initiates a manual recovery record without requiring a Checkpoint. Show the basis, selected content, differences and previous versions to every device. Each independently accepts or declines, even on the chosen history and within the same Epoch. Keep locally confirmed permanent denials in force. Unsigned withdrawal reports from other devices require local review. Neither the Token nor another device's approval installs an Owner, Admin or Recovery Key. Remain unsigned until a separate explicit trust bootstrap. A device can review the Epoch change and recovery together if it explicitly confirms both.

## Reconstruction when the server is gone

After the same pre-transfer sensitivity warnings and confirmation, gather surviving device evidence into isolated recovery staging. This cannot substitute for a full archive in the migration importer. Identify a publication by (Namespace UUID, Epoch, Revision) and a resource history entry by that tuple plus Resource UUID. Compare digests to validate content. Collapse only exact duplicate evidence. Preserve distinct parent references, receipts, signatures and Checkpoints even when payload storage is shared. If evidence conflicts at one identity, keep both accounts for review. Pending Commits retain their own IDs without invented Revisions.

For example, identical values of one resource at A/101 and B/101 can share payload storage. Both occurrences and their history must remain independently recoverable.

Combine verified permanent denials before evaluating grants. Compare trusted ancestors where available and preserve the verifiable common history and verified extensions. Apply the Epoch and manual acceptance rules above even if no conflicting head has yet surfaced. An incompatible fork requires the [divergent history procedure](#divergent-formal-history). Missing history or a partial inventory never establishes deletion or absence of compromise. Report unrecoverable revisions, proposals, unavailable secrets and incomplete verification paths.

Require manual review of unverifiable configuration and preserve identity denials until validity can be independently proven. Ordinary approval cannot fabricate continuity. A lost trust anchor needs independent recovery or explicit new enrollment. A service Token reset is insufficient. The new server cannot guarantee recovery of data no surviving device retained.

## Corrupted client storage

Keep accepted anchors, checkpoint floors, grant provenance, forced disables and revocation evidence independently durable and backed up outside the ordinary sync database. Preserve the latest validated local graph or materialized generation with integrity information. Maintain compatible recovery boundaries across the graph, credential references and authorization store.

Back up resource ownership, explicit unlink markers, whole-Commit and dependency holds, per-target delivery state and uncertain receipt evidence independently on the device at a common recovery generation. Never include these private decisions in a Namespace archive. Reconcile them with the restored graph and outbox before allowing a full refresh or queue replay. A stale or missing record cannot establish permission to link or send. Pause affected automatic association and delivery until reviewed. A confirmed unlink still requires explicit manual rebinding. An uncertain outcome permits only a receipt query without retransmission.

| State | Response |
| --- | --- |
| Sync database unreadable | Preserve the database and side files, pause automatic transfer and signing, surface recovery mode |
| Directory mode | Check publication journal and independent YAML, retain external edits, validate a complete graph |
| Managed mode | Try the last independently valid snapshot and preserve recoverable local resources |
| Trust evidence unavailable or inconsistent | Deny affected authorizations, keep verified independent operation available |
| Unsent or dirty work | Recover copies into review, reconcile prior receipts before retry and report missing data |

Work on copies. Compare independent trust backups and local floors before enabling automatic review. Never erase permanent records, reset to a new trust root, accept lower checkpoints or retry stale writes to make recovery appear successful. Show a recovery report and require explicit local acceptance before resuming automatic operation.
