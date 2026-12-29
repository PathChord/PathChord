# Backup, migration and local recovery

## Portable archives

A portable backup contains the complete retained Namespace. Record the UUID, highest allocated Revision, formal head, publication and retry receipts, resource UUIDs, payloads and history, base links, pins, pending Commits and review decisions, tombstones, public identities, grants, permanent revocations, administrator transitions, signatures, proofs, Checkpoints and recovery audit. Preserve immutable content and distinguish unavailable history already pruned under retention from an incomplete export.

Exclude service API Tokens and their verifiers, invitation secrets, private keys, local settings and host bindings. Shared subscriptions and proxy authentication data can remain in current, pinned, pending or historical content. A scoped resource export is ineligible for backup import. There is no selective migration. Independent client reconstruction remains a separate disaster recovery operation.

## Planned migration

1. Require access to the complete Namespace. Before export disclose the sensitive categories and warn that the archive may include old credentials and pending submissions. Require explicit operator confirmation. Quiesce publication, record the last trusted Checkpoint when present and capture a consistent full archive. Preserve local outboxes independently.
2. Before transferring any archive bytes, identify the target and repeat the sensitive-data warning on the sending side. Require separate explicit confirmation. Declining cancels the whole transfer. Never send a partial substitute. Validate the complete manifest, continuity, signatures where present, UUID, references and digests in isolated staging. Keep unverifiable records for review and block conflicting activation.
3. Pause each local queue before changing its destination. Confirm the new HTTPS origin and network mode, obtain a fresh Token and compare the Namespace UUID and trusted history. Switch the active binding explicitly. Never send old access or proxy credentials to the new server.
4. Restore the Revision high-water mark before permitting ordinary writes. Investigate later evidence from the old server before resuming. Reconcile queued work under the independent client policy below. An old backup alone cannot establish current authority. No automatic failover, redirect or mirroring is allowed.

## Local migration review

A matching UUID alone cannot authorize data disclosure. Treat a change of active server as a local migration even when displayed names match. Preserve local decisions from the device's own store. A server archive cannot supply local policy. Keep unsigned Namespaces on manual review.

| State | On confirmed migration of the same Namespace |
| --- | --- |
| Identity and trust | Retain verified Owner, Admin and Recovery history, grants and provenance, permanent denials, checkpoint and resource floors |
| Local policy | Retain trust switches for enrollment, replacement and revocation, forced disables, resource and dependency filters, conflict bindings and remembered target choices |
| Work | Retain resource UUID mappings, dirty edits, unsent commits and delivery receipts. Keep this destination paused |
| Server access | Confirm the new address and network mode, reissue the Token, and require explicit new proxy credential binding if needed |
| Disclosure and automation | Independently reconfirm sensitive upload classes, including whole subscriptions, automatic commit, automatic push and automatic signing |

Show these decisions together with the effective new Token scope. The archive confirmation covers only that single transfer. Until the separate device review is complete, allow existing local operation but no client publication to the new origin, including manual or previously queued transfers. A declined permission stays off. Before release fetch the target state, check revocations, reauthorize and reproject queued changes against the new policy. Hold incompatible items for review. Changed content needs a new commit and fresh signing for trusted publication. Never replay an old upload verbatim merely because it was previously approved. Do not disturb unrelated targets.

## Divergent formal history

A stale conditional update is an ordinary conflict. An invalid stored checkpoint candidate can use [checkpoint recovery](signing-and-trust.md#checkpoint-recovery). Two incompatible verified histories require disaster recovery. No force push or normal checkpoint retry can switch between them.

1. Freeze affected automatic publication and application. Preserve each device's accepted baseline, local edits and queued work. Collect all known divergent heads, proofs, formal Revision floors and verified permanent denials. Never select a history solely by time or number.
2. An authorized administrator reviews the histories and resolves differences locally. Select a primary continuation, preserve unmerged ordinary edits for review and include the union of verified permanent revocations at their original scopes. Revalidate the complete recovered state and obtain the required approvals. Preserve the original evidence.
3. Conditionally append a recovery publication above every known formal Revision, with a signed recovery Checkpoint recording the selected predecessor and explicit references to the other covered heads. These references evidence discontinuity resolution and cannot serve as ordinary merge parents. If storage advances, reassess before publication.
4. A client already on the selected history checks normal continuity. A client on another history must verify that the recovery decision explicitly covers its accepted head, show the affected changes and obtain local confirmation before crossing to the new state. Verify signing authority, monotonic progress and preservation of all known permanent denials on either path. An omitted head, unresolved authority or declined decision leaves that device paused. Never require unilateral abandonment of its stored baseline.
5. Continue one linear history. Reconcile pending work locally before new publication. Keep prior records and the recovery audit. A later-discovered incompatible history reopens recovery.

## Reconstruction when the server is gone

After the same pre-transfer sensitivity warnings and confirmation, gather surviving device evidence into isolated recovery staging. This cannot substitute for a full archive in the migration importer. Deduplicate by Namespace, UUID, revision and digest. Retain conflicting payloads for review. Combine verified permanent denials before evaluating grants. Compare trusted ancestors and preserve the highest verifiable common history and any verified extensions. An incompatible fork requires the [divergent history procedure](#divergent-formal-history). Missing history or a partial inventory never establishes deletion or absence of compromise. Report unrecoverable revisions, proposals, unavailable secrets and incomplete verification paths.

Require manual review of unverifiable configuration and preserve identity denials until validity can be independently proven. Ordinary approval cannot fabricate continuity. A lost trust anchor needs independent recovery or explicit new enrollment. A service Token reset is insufficient. The new server cannot guarantee recovery of data no surviving device retained.

## Corrupted client storage

Keep accepted anchors, checkpoint floors, grant provenance, forced disables and revocation evidence independently durable and backed up outside the ordinary sync database. Preserve the latest validated local graph or materialized generation with integrity information. Maintain compatible recovery boundaries across the graph, credential references and authorization store.

| State | Response |
| --- | --- |
| Sync database unreadable | Preserve the database and side files, pause automatic transfer and signing, surface recovery mode |
| Directory mode | Check publication journal and independent YAML, retain external edits, validate a complete graph |
| Managed mode | Try the last independently valid snapshot and preserve recoverable local resources |
| Trust evidence unavailable or inconsistent | Deny affected authorizations, keep verified independent operation available |
| Unsent or dirty work | Recover copies into review, reconcile prior receipts before retry and report missing data |

Work on copies. Compare independent trust backups and local floors before enabling automatic review. Never erase permanent records, reset to a new trust root, accept lower checkpoints or retry stale writes to make recovery appear successful. Show a recovery report and require explicit local acceptance before resuming automatic operation.
