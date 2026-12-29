# Signing and trust

## Local authority

A Token controls storage access. Only the local verifier can turn a signed statement into authority to skip a review. Neither Root nor Namespace Admin Tokens confer signing rights. A device can review unsigned data indefinitely. A local acceptance does not establish trust in an author or publish approval.

Maintain one verified trust history per stable Namespace ID and local source binding. On first use or transition from unsigned operation, independently verify the proposed Owner and any Recovery Key fingerprints locally, even when delivered by invitation. Check the invitation's known checkpoint against the history. A device without an independent baseline cannot establish freshness merely by asking the server. Keep manual review available before bootstrap. Do not trust a replacement server origin implicitly.

| Key | Authority |
| --- | --- |
| One Owner | All ordinary administrative operations, grant and remove Admin keys, sign successor Owner transitions, bind an optional distinct Recovery Key |
| Zero or more Admins | Approve portable changes and device operations, publish checkpoints within delegated authority |
| Optional Recovery Key | Force a new Owner, optionally invalidate all Admins at that transition, replace or remove its own binding |

An Owner can operate alone. Enabling recovery delegates final recovery authority. Subsequent Owner rotations preserve that binding. No Owner alone can remove or supersede it. Losing the last recovery credential can make that protection irreversible. No Token reset recovers signing authority.

Validate transitions against the previously accepted authority set. A checkpoint signed by an Admin cannot ratify its own elevation. Verify the separate authorization for every authority transition before using the successor set. A recovered Owner supersedes the previous key. Recovery leaves device grants in place. In a compromise, apply the review process below. If competing valid histories exist, preserve evidence and require explicit recovery before accepting either branch.

## Key handling

Use SSHSIG for v1. Support local OpenSSH key import including passphrase protection, automatic generation and compatible SSH Agent signing for Owner, Admin and Recovery credentials. An agent signs on its host without exporting private keys. Include Bitwarden and 1Password in interoperability tests. Honor prompts and refusals. Keep Web clients away from host private keys and arbitrary agent calls.

Default to Ed25519. Accept ECDSA on P-256, P-384 and P-521 and RSA with SHA-256 or SHA-512. Imported RSA requires at least 2048 bits and newly generated RSA at least 3072 bits. Reject DSA and SHA-1 signatures. Reserve FIDO2 support for a separately tested extension. These choices concern management signatures only. Device authentication retains its existing TLS credentials.

## Review, commit and checkpoint

1. Display the changes, source, operation and recipient scope. Allow batch approval, rejection or signing on another client. Automatic signing defaults off per source and resource type. Only direct user edits to ordinary configuration in a trusted UI or CLI qualify. Filesystem events, background actions, merges, remote content, subscriptions and external API or MCP calls never qualify. Identity and administrative changes always require explicit signing consent. Agent failure leaves a pending change.
2. Bind the operation, Namespace ID, resource UUID and identity, base revision, compatibility, related group and canonical payload digest into each change. Include a fresh per-leaf nonce so a proof for another resource does not expose predictable hidden entries through dictionary matching. Canonicalize with RFC 8785 JCS. Preserve ordered lists. Bind the selected hash profile and leaf count in the batch statement.
3. Sign one Merkle root per reviewed batch, including its stable commit ID and Namespace. Local IDs allow offline signing before allocation of remote revisions. Changing content or signed ancestry requires a new signature. Use a separate SSHSIG purpose for checkpoints. Freeze canonical encodings, tree order, leaf and node separation, odd-size behavior and proof bounds in shared interoperability fixtures.
4. Deliver only authorized leaves and their paths of sibling digests. Keep names, labels, values and listings of hidden resources out of proof headers. Verify the proof, signed operation and actor authority locally. This protects content while proof size may reveal tree shape.
5. A checkpoint binds the Namespace, increasing trusted version, parent digest, trusted resource versions and digests, signer authority state and permanent revocations via authenticated commitments. A client verifies the accepted entry against both its signed commit and the checkpoint state. Keep the synchronization cursor independent. A service revision alone carries no trust.
6. Serialize checkpoint publication through a conditional parent update. After a conflict fetch the tip, verify continuity, review semantic conflicts and sign the revised checkpoint. Unchanged commit statements keep their own signatures. Preserve the latest verified checkpoint across restarts independently of the disposable sync cache. Missing proofs pause automatic application. Regressions fail and verified divergence freezes automatic application with a diagnostic.

A server can withhold unseen changes. Local history detects rollback and observed forks without guaranteeing global freshness. No renewable lease or periodic signature gates local forwarding. Unsigned Namespaces use ordinary version checks and human approval.

## Historical and future signatures

One valid authorized signature suffices per operation. Diagnose extra invalid, unsupported and unknown signatures individually. A known-invalid signature alone cannot become an unsigned submission. A previously unknown key needs independent trust or explicit review of the data without granting that key authority. No signature overrides local credential, conflict or revocation policy.

Use distinct policies for signing new content and verifying old evidence. Keep format, version, purpose, signer ID, hash and signature algorithms explicit. Preserve proof chains across key and algorithm transitions. Permit parallel signatures during migration. Leave threshold policies, mandatory combined verification and post-quantum signature formats to future versions.

Normal removal preserves existing grants and provably accepted history. Validate order using earlier trusted checkpoints. Signer timestamps and server ordering alone cannot establish precedence. Compromise permanently disqualifies the key from new approvals. Preserve applied configuration and grants pending review, block automatic acceptance of outstanding affected changes and retain permanent revocations. Index impact by signer, revision and device, expose incomplete history and allow batch review, re-signing or withdrawal. Apply the same process after recovery from Owner compromise.
