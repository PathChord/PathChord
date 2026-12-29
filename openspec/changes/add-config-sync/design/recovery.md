# Backup, migration and local recovery

## Portable archives

Export a versioned manifest with Namespace UUID, archive scope and completeness, resource UUIDs and revisions, base links, payload digests, pins, pending proposals, explicit tombstones, public identities, grants, permanent revocations, signer transitions, signatures, proofs and checkpoint history. Verify record membership, referential integrity, supported versions and digests on import. Preserve signed bytes and separate unverifiable entries for review. A filtered export cannot claim to be a complete backup.

Exclude bearer secrets, invitation material, private keys, local trust choices and host bindings. Explicitly shared sensitive resource values can be present. Warn the operator and protect the archive accordingly. A server archive cannot replace the independent local trust backup.

## Planned migration

1. Stop publication at the old origin, record the last accepted checkpoint and take a consistent export. Preserve unsent device queues independently.
2. Stage the import into isolated storage at the target. Require authorized creation or explicit recovery for a colliding UUID. Check protected history, revisions, signatures and revocations against independent client evidence before cutover. Do not overwrite divergence.
3. Issue fresh Tokens on the new host. On each device locally verify the new HTTPS origin, same Namespace UUID and continuity with the pinned checkpoint. Switch the one active binding explicitly. Preserve resource associations, floors and denials. Review permissions before resuming.
4. Reconcile old-instance edits and queued commits through normal recovery. Do not mirror, fail over or follow redirects. Switching back requires the same checks. A stale volume alone cannot restore authority.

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
