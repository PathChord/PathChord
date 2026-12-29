# Identity synchronization

## Enrollment without copying keys

Publish public identities and enrollment decisions separately from private credential storage. A directory entry includes role, logical identity, display name and public fingerprint. Egress connection information binds the verified canonical Egress ID to its expected key. Never use a device label as proof of continuity.

Users can inspect and select an entry for local enrollment even in an unsigned Namespace. Show the full fingerprint, source, intended peer and action before local verification. Register only the selected association. Adding a source, accepting an invitation or uploading an entry alone gives no traffic access.

Keep independent local switches per server and Namespace for trusting signed Ingress keys on Egress, signed Egress keys on Ingress, signed replacement and global compromise revocation. All four default off. An authorized signer can approve both sides, but each side decides independently. Signed source withdrawals may be applied automatically only within a locally delegated revocation scope. Otherwise request review. Unsigned withdrawals always require review. Local settings cannot arrive by sync.

## Local records and enforcement

Share one fingerprint record while tracking role, peer ID, target and provenance on each grant. A direct local enrollment and two Namespace grants remain three distinct reasons to allow the same peer. An entry approved manually from a Namespace retains that provenance unless explicitly converted. Keep a local forced disable and permanent fingerprint denials outside the portable grant set.

Evaluate in order for the exact peer and target.

1. A local global compromise denial rejects all occurrences, including manual enrollments.
2. Local forced disable rejects until explicitly lifted locally.
3. Discard removed, disabled, superseded and source-revoked grants. Honor explicit grant expiry where present.
4. At least one remaining valid grant permits enrollment-based admission, subject to normal TLS possession and local policy. Otherwise deny.

Reconcile Egress changes against the observed authorization generation and audit the responsible source. Recompute after concurrent writes. Preserve independent per-Path TLS state and verify possession at connection time. Losing the last effective grant terminates affected Sessions and invalidates associated tickets. A source-only change that leaves admission valid must not disrupt unrelated grants.

## Rotation and replacement

Verify continuity from the existing non-compromised key to the new key for normal synchronized rotation. Bind the proof to the logical peer, role, old and new fingerprints and operation. Retain bounded overlap and existing staging, promotion and cancellation rules. Withdrawal of a superseded credential closes its Sessions and invalidates its tickets.

Loss or compromise requires a fresh key and explicit replacement or new enrollment. The old key cannot authorize subsequent rotation. Reusing a name is harmless. Reusing a revoked fingerprint in the affected scope is forbidden. When continuity is absent, a trusted explicit replacement statement and local replacement opt-in are both necessary to skip review. An approval for an addition cannot replace a binding.

## Removal and compromise

| Event | Effect |
| --- | --- |
| Source unavailable, directory omission, Token loss or record deletion | Preserve local grants |
| Explicit grant removal | Remove this source's grant only and permit later enrollment |
| Accepted source compromise | Permanently deny this fingerprint in the source and remove affected active grants |
| Requested global compromise | Apply the accepted source decision and prompt before widening unless local policy delegates global revocation |
| Accepted global compromise | Persist a local denial across all sources and remove all grants for the fingerprint |

Persist permanent denials before acknowledging removal. Preserve the revocation evidence on the server indefinitely and keep local rollback protection across detach, restoration and filtering changes. Catch up missed withdrawals on the next authorized sync independently of ordinary configuration conflicts. Offline peers can continue to use valid grants until they receive an applicable withdrawal. Report pending review separately from enforcement.
