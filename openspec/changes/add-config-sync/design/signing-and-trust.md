# Signing and trust

## Local authority

A Token controls storage access. Only the local verifier can turn a signed statement into authority to skip a review. Neither Root nor Namespace Admin Tokens confer signing rights. A device can review unsigned data indefinitely. A local acceptance does not establish trust in an author or publish approval.

Maintain one verified trust history per stable Namespace ID and local source binding. On first use or transition from unsigned operation, independently verify the proposed Owner and any Recovery Key fingerprints locally, even when delivered by invitation. An inviting client must attach its latest known verified checkpoint when available. Compare it with local history. Mark an invitation lacking independent evidence as unverified and require local verification before automatic trust. A device without an independent baseline cannot establish freshness merely by asking the server. Keep manual review available before bootstrap. Do not trust a replacement server origin implicitly.

| Key | Authority |
| --- | --- |
| One Owner | All ordinary administrative operations, grant and remove Admin keys, sign successor Owner transitions, bind an optional distinct Recovery Key |
| Zero or more Admins | Approve portable changes and device operations, sign Checkpoints within delegated authority |
| Optional Recovery Key | Force a new Owner, optionally invalidate all Admins at that transition, replace or remove its own binding |

An Owner can operate alone. Enabling recovery delegates final recovery authority. Subsequent Owner rotations preserve that binding. No Owner alone can remove or supersede it. Losing the last recovery credential can make that protection irreversible. No Token reset recovers signing authority.

After Genesis, validate authority transitions against the previously accepted authority set. A checkpoint signed by an Admin cannot ratify its own elevation. Verify the separate authorization for every authority transition before using the successor set. A recovered Owner supersedes the previous key. Recovery leaves device grants in place. In a compromise, apply the review process below. If competing valid histories exist, preserve evidence and require explicit recovery before accepting either branch.

## Initial signing authority

The [Genesis transaction](sync-protocol.md#genesis-transaction) requires a full-scope Namespace Admin Token and the first Owner’s explicit signing approval. The initialization Commit establishes the proposed Owner and optional distinct Recovery Key. The Genesis Checkpoint has no parent Checkpoint. It binds the previous unsigned head or empty baseline and the new publication. The first Owner signs both statements for their respective purposes.

Each device checks both statements against the proposed Owner, independently confirms the Owner and any Recovery Key fingerprints and validates the transition before trusting the new chain. Until then retain working configuration and grants, enforce existing denials and permit manual review of unsigned content. Do not convert a failed signed statement into an unsigned proposal. A late device must be able to retrieve Genesis and the retained succession evidence.

For example, Genesis at Revision 101 records unsigned head 100. No legacy resource, peer or pending Commit becomes trusted by inclusion in that baseline. Later signed publications can approve selected resources in batches. Leave the rest unsigned, preserve pending work and recheck the current base before publishing it. Never alter historical signatures or infer new grants. Preserve all permanent revocations. No in-place downgrade is allowed, including during recovery.

### Initial verification outcomes

| Observation | Local response |
| --- | --- |
| Transaction failed before commit | The Namespace remains unsigned. Retry initialization against the current head |
| Authenticated evidence is unavailable or incomplete | Wait for evidence and preserve existing valid state. Do not infer corruption |
| Valid evidence, fingerprint confirmation deferred | Continue manual review. No automatic acceptance or global freeze |
| Initialization Commit or Genesis Checkpoint has no valid first Owner approval | Pause affected synchronization and investigate the original record. Preserve the failure evidence |
| A previously trusted successor fails validation | Use ordinary checkpoint recovery only with a known trusted parent |

A device reporting a mismatch cannot by itself freeze the server. Check independent retained evidence and rule out incomplete reads and local verifier errors first. A valid additional signature on the same required statement still counts. An invalid first publication cannot authorize its own replacement. Follow [Genesis recovery](recovery.md#genesis-recovery) when no trusted parent exists.

### Evidence for restricted readers

Every valid Namespace reader needs the original public trust baseline and the minimum succession, delegation, withdrawal, recovery and Checkpoint evidence needed for its permitted view and the permanent revocation directory. This includes a newly invited reader with no matching ordinary objects after an Owner rotation. Fetch the proof independently of ordinary filters. Verify continuity and appropriate signing authority locally before accepting the current signer. Do not infer missing links from the advertised current Owner or invite. Never return unrelated resource data, administrator notes, private material or a directory of hidden objects through this channel.

## Key handling

Use SSHSIG for v1. Support local OpenSSH key import including passphrase protection, automatic generation and compatible SSH Agent signing for Owner, Admin and Recovery credentials. An agent signs on its host without exporting private keys. Include Bitwarden and 1Password in interoperability tests. Honor prompts and refusals. Keep Web clients away from host private keys and arbitrary agent calls.

Default to Ed25519. Accept ECDSA on P-256, P-384 and P-521 and RSA with SHA-256 or SHA-512. Imported RSA requires at least 2048 bits and newly generated RSA at least 3072 bits. Reject DSA and SHA-1 signatures. Reserve FIDO2 support for a separately tested extension. These choices concern management signatures only. Device authentication retains its existing TLS credentials.

## Review, commit and checkpoint

1. Display the changes, source, operation and recipient scope. Allow batch approval, rejection or signing on another client. Automatic signing defaults off per source and resource type. Only direct user edits to ordinary configuration in a trusted UI or CLI qualify. Filesystem events, background actions, merges, remote content, subscription refreshes and external API or MCP calls never qualify. Identity and administrative changes always require explicit signing consent. Agent failure leaves a pending change.
2. Bind the operation, Namespace ID, Epoch, resource UUID and identity, base revision or local parent commit, compatibility, related group and canonical payload digest into each change. Include a fresh per-leaf nonce so a proof for another resource does not expose predictable hidden entries through dictionary matching. Canonicalize with RFC 8785 JCS. Preserve ordered lists. Bind the selected hash profile and leaf count in the batch statement.
3. Sign one Merkle root per reviewed batch, including its stable commit ID and Namespace. Local IDs allow offline signing before allocation of remote revisions. Changing content or signed ancestry requires a new signature. Use a separate SSHSIG purpose for checkpoints. Freeze canonical encodings, tree order, leaf and node separation, odd-size behavior and proof bounds in shared interoperability fixtures.
4. Deliver only authorized leaves and their paths of sibling digests. Keep names, labels, values and listings of hidden resources out of proof headers. Verify the proof, signed operation and actor authority locally. A readable object may itself name a hidden dependency. Its proof may reveal the batch shape. The server cannot add hidden object details or counts.
5. A Checkpoint binds the Namespace, Epoch, candidate Revision, parent digest, trusted resource versions and digests, signer authority state and the required permanent revocation directory version and commitment. Confirm the local directory covers that version on the same verified history before granting new automatic trust. An earlier successful fetch alone is insufficient. A client verifies the accepted entry against both its signed commit and the checkpoint state. Keep the synchronization cursor independent. A service revision alone carries no trust.
6. After Genesis, for ordinary signed publication verify the observed parent and fetch a non-reserving candidate. Sign the Checkpoint independently of the Commit. Submit both together. The server commits the Revision, Checkpoint, state and receipt atomically or consumes no number. On conflict fetch current state and repeat local validation. A changed candidate requires a new Checkpoint signature. Only unchanged signed Commit inputs permit signature reuse. Never append a late standalone Checkpoint.
7. Persist the accepted Epoch, Revision and trusted Checkpoint independently of the disposable cache. Evaluate each required statement separately. Only a statement without a valid authorized signature fails the signature check. On failure suspend affected automatic activity, preserve the last verified state and never fall back to unsigned acceptance.

A server can withhold unseen changes. Local history detects rollback and observed forks without guaranteeing global freshness. No renewable lease or periodic signature gates local forwarding. Unsigned Namespaces use ordinary version checks and human approval. Follow [unsigned recovery](recovery.md#unsigned-recovery) without introducing an implicit trust root. Never compare numeric floors across Epochs or switch Epochs without local confirmation.

## Checkpoint recovery

For an invalid Genesis use [the original-copy procedure](recovery.md#genesis-recovery) instead. With a previously verified parent, track the atomic publication validator separately from the last locally verified Epoch, Revision and Checkpoint digest. Neither a successful upload nor a later storage position grants trust. A stored candidate may be invalid even when its server-side conditional write succeeded.

1. On an invalid candidate, rollback or verified fork, preserve the local baseline, effective grants and running configuration. Pause automatic publication and application for the affected history. Retain the suspect evidence for inspection. Independently verifiable permanent revocations still take priority. Do not treat an unverified branch as a source of new authority.
2. An authorized administrator reviews the last trusted checkpoint, observed tip and conflicting records. Two incompatible verified histories require the [disaster recovery procedure](recovery.md#divergent-formal-history). Ordinary checkpoint repair cannot select a branch. Show the impact and preserve permanent denials. A conflicting branch cannot silently lower any device's accepted floor.
3. Sign an explicit recovery record identifying the Namespace, last verified parent, anomalous storage tip, reviewed anomaly and resulting state. Bind the audit reason and retained evidence references. Require authority for every affected operation. Recovery of a storage history grants no extra Owner or Recovery Key powers.
4. Publish a fresh signed recovery Commit and its matching Checkpoint atomically against the current storage validator. Preserve the anomaly and audit history. For example, after trusted 101 and a stored but untrusted publication at 102, the recovery record references the observed bad tip for concurrency and extends trusted 101 for verification at a fresh Revision above 102. A changed tip requires fresh review. Never copy the invalid candidate's claimed version into a local floor.
5. Each client independently checks continuity, authority, revocations and the recovery decision before resuming. Devices with incompatible accepted branches require the explicit disaster recovery record and local confirmation. If the host cannot accept recovery, use [explicit migration](recovery.md#planned-migration).

## Historical and future signatures

Require one valid authorized signature for each operation in the Commit and independently for the Checkpoint. Success on one cannot cover failure of the other. This applies to Genesis and signed recovery as well. Extra signatures cannot veto a valid approval. Diagnose extra invalid, unsupported and unknown signatures individually. A known-invalid signature alone cannot become an unsigned submission. A previously unknown key needs independent trust or explicit review of the data without granting that key authority. No signature overrides local credential, conflict or revocation policy.

Use distinct policies for signing new content and verifying old evidence. Keep format, version, purpose, signer ID, hash and signature algorithms explicit. Preserve proof chains across key and algorithm transitions. Permit parallel signatures during migration. Leave threshold policies, mandatory combined verification and post-quantum signature formats to future versions.

Normal removal preserves existing grants and provably accepted history. Validate order using earlier trusted checkpoints. Signer timestamps and server ordering alone cannot establish precedence. Compromise permanently disqualifies the key from new approvals. Preserve applied configuration and grants pending review, block automatic acceptance of outstanding affected changes and retain permanent revocations. Index impact by signer, revision and device, expose incomplete history and allow batch review, re-signing or withdrawal. Apply the same process after recovery from Owner compromise.
