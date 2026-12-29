# Backup, migration and local recovery

## Portable archives

Export a versioned manifest with Namespace UUID, archive scope and completeness, resource UUIDs and revisions, base links, payload digests, pins, pending proposals, explicit tombstones, public identities, grants, permanent revocations, signer transitions, signatures, proofs, checkpoint history, recovery decisions and retained anomaly audit evidence. Verify record membership, referential integrity, supported versions and digests on import. Preserve signed bytes and separate unverifiable entries for review. A filtered export cannot claim to be a complete backup.

Exclude bearer secrets, invitation material, private keys, local trust choices and host bindings. Explicitly shared sensitive resource values can be present. Warn the operator and protect the archive accordingly. A server archive cannot replace the independent local trust backup.

## Planned migration

1. Stop publication at the old origin, record the last accepted checkpoint and take a consistent export. Preserve unsent device queues independently.
2. Stage the import into isolated storage at the target. Require authorized creation or explicit recovery for a colliding UUID. Check protected history, revisions, signatures and revocations against independent client evidence before cutover. Do not overwrite divergence.
3. Pause the local queue before any target change. Confirm the new HTTPS origin and network access mode locally, compare the UUID and reconcile the pinned checkpoint where present. Obtain a fresh Token from the new host. Switch the single active binding explicitly. Never send old access or proxy credentials to the new destination.
4. Reconcile old-instance edits and queued commits through normal recovery. Do not mirror, fail over or follow redirects. Switching back requires the same checks. A stale volume alone cannot restore authority.

## Local migration review

A matching UUID alone cannot authorize data disclosure. Treat a change of active server as a local migration even when displayed names match. Preserve local decisions from the device's own store. A server archive cannot supply local policy. Keep unsigned Namespaces on manual review.

| State | On confirmed migration of the same Namespace |
| --- | --- |
| Identity and trust | Retain verified Owner, Admin and Recovery history, grants and provenance, permanent denials, checkpoint and resource floors |
| Local policy | Retain trust switches for enrollment, replacement and revocation, forced disables, resource and dependency filters, conflict bindings and remembered target choices |
| Work | Retain resource UUID mappings, dirty edits, unsent commits and delivery receipts. Keep this destination paused |
| Server access | Confirm the new address and network mode, reissue the Token, and require explicit new proxy credential binding if needed |
| Disclosure and automation | Independently reconfirm sensitive upload classes, including whole subscriptions, automatic commit, automatic push and automatic signing |

Show these decisions together with the effective new Token scope. Until reviewed, allow existing local operation but no uploads to the new origin, including manual or previously queued transfers. A declined permission stays off. Before release fetch the target state, check revocations, reauthorize and reproject queued changes against the new policy. Hold incompatible items for review. Changed content needs a new commit and fresh signing for trusted publication. Never replay an old upload verbatim merely because it was previously approved. Do not disturb unrelated targets.

## Reconstruction when the server is gone

Collect permitted exports from multiple clients into staging. Deduplicate by Namespace, UUID, revision and digest. Retain conflicting payloads for review. Combine verified permanent denials before evaluating grants. Compare trusted ancestors and preserve the highest verifiable common history and any verified extensions. An incompatible fork stops automatic acceptance. Missing history or a partial inventory never establishes deletion or absence of compromise. Report unrecoverable revisions, proposals, unavailable secrets and incomplete verification paths.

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
