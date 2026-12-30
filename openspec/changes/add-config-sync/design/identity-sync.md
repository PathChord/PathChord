# Identity synchronization

## Enrollment without copying keys

Publish public identities and enrollment decisions separately from private credential storage. A directory entry includes role, logical identity, display name and public fingerprint. Egress connection information binds the verified canonical Egress ID to its expected key. Never use a device label as proof of continuity.

Users can inspect and select an entry for local enrollment even in an unsigned Namespace. Show the full fingerprint, source, intended peer and action before local verification. Register only the selected association. Adding a source, accepting an invitation or uploading an entry alone gives no traffic access.

Keep independent local switches per Namespace and confirmed source binding for trusting signed Ingress keys on Egress, signed Egress keys on Ingress, signed replacement and global compromise revocation. All four default off. An authorized signer can approve both sides, but each side decides independently. Signed source withdrawals may be applied automatically only within a locally delegated revocation scope. Otherwise request review. Unsigned withdrawals always require review. Local settings cannot arrive by sync.

### Public grant records

Carry a grant as a `DeviceGrant` change. Its content names the exact `peer`,
`target`, peer `role` (`ingress` or `egress`), `displayName`, 32-byte TLS
`fingerprint`, tagged `action` and optional `expiresAtMs`. Use byte arrays for
fingerprints in these role records. Bind the Namespace, Epoch and Revision
from verified publication evidence. Never copy local trust switches into a
grant. A `remove` action is a withdrawal, while an ordinary deletion or a
missing grant is not. Permanent compromise reports use the independent
revocation directory and retain their own wire encoding.

The `rotate` and `replace` actions bind a `prior` fingerprint. Normal rotation
requires a separate ML-DSA-65 proof under the exact eligible predecessor Path
credential. Bind the candidate, peer, role, target, source and both keys to
the dedicated `pathchord-peer-rotation-v1` purpose. Recheck the prior pin at
the role transaction boundary. Replacing a lost key requires explicit review
or the separate local signed replacement option.

## Local records and enforcement

Attribute legacy enrollments to `Local` once, preserving current states, generation, staged keys, audit and existing revocations. Before allowing admission or deleting legacy records, add every identifiable fingerprint associated with a revoked record to the durable local denial set. Make migration idempotent, report incomplete evidence and never infer a fingerprint from a reused device name. No migration event triggers a remote publication.

Share one fingerprint record while tracking role, peer ID, target and provenance on each grant. A direct local enrollment and two Namespace grants remain three distinct reasons to allow the same peer. An entry approved manually from a Namespace retains that provenance unless explicitly converted. Keep a local forced disable and permanent fingerprint denials outside the portable grant set.

Evaluate in order for the exact peer and target.

1. A local global compromise denial rejects all occurrences, including manual enrollments.
2. Local forced disable rejects until explicitly lifted locally.
3. Discard removed, disabled, superseded and source-revoked grants. Honor explicit grant expiry where present.
4. At least one remaining valid grant permits enrollment-based admission, subject to normal TLS possession and local policy. Otherwise deny.

Reconcile Egress changes against the observed authorization generation and audit the responsible source. Recompute after concurrent writes. Preserve independent per-Path TLS state and verify possession at connection time. Losing the last effective grant terminates affected Sessions and invalidates associated tickets. A source-only change that leaves admission valid must not disrupt unrelated grants.

### Egress configuration and Ingress trust

Retain the complete Egress configuration, including `publicKey` and optional `nextPublicKey`. Check each fingerprint independently for its canonical peer before allowing a connection. A signed configuration edit is insufficient to approve a key. An unapproved key can be displayed and edited while ineligible. Loss of the last grant immediately closes connections using that key and prevents new ones, even if the descriptor would normally require a restart to change.

Preserve the origin of synchronized keys outside YAML across materialization, reload, localization, detach and restart. Converting configuration to local ownership does not convert its grants. When provenance is uncertain, preserve the descriptor but block the affected identity pending verification. Explicit user-authored local YAML retains its existing enrollment semantics subject to local disable and permanent denial. Never infer a manual enrollment from a generated file by its presence alone.

## Rotation and replacement

Treat another fingerprint for the same `ingress_id` as a conflict unless explicitly rotating or replacing it. Multiple sources cannot enlarge the existing one-primary, one-staged-key limit. Verify continuity from the existing non-compromised key to the new key for normal synchronized rotation. Bind the proof to the logical peer, role, old and new fingerprints and operation. Retain bounded overlap and existing staging, promotion and cancellation rules. Withdrawal of a superseded credential closes its Sessions and invalidates its tickets.

Loss or compromise requires a fresh key and explicit replacement or new enrollment. The old key cannot authorize subsequent rotation. Reusing a name is harmless. Reusing a revoked fingerprint in the affected scope is forbidden. When continuity is absent, a trusted explicit replacement statement and local replacement opt-in are both necessary to skip review. An approval for an addition cannot replace a binding.

## Removal and compromise

| Event | Effect |
| --- | --- |
| Source unavailable, directory omission, Token loss or record deletion | Preserve local grants |
| `remove-source` | Remove one selected grant, preserving other sources and permitting later explicit reauthorization |
| Local `disable` or `enable` | Block admission across sources or clear the local block subject to remaining grants and denials |
| Local `revoke` | Atomically terminate the device record and permanently deny every currently associated fingerprint, including primary and staged, across local sources |
| Local `revoke-key` | Permanently deny only the explicitly selected fingerprint across local sources and withdraw its resources |
| Local `cancel-key` | Cancel staging without declaring compromise |
| Local `delete` | Delete the inactive record after cleanup while preserving the permanent denial |
| Accepted source compromise | Permanently deny this fingerprint in the source and remove affected active grants |
| Requested global compromise | Apply the accepted source decision and prompt before widening unless local policy delegates global revocation |
| Accepted global compromise | Persist a local denial across all sources and remove all grants for the fingerprint |

Removing the final source leaves no effective authorization and triggers normal cleanup without recording compromise. Remember the removed source decision so replay of an unchanged grant cannot restore it. Both local revocation commands affect all associations of each selected fingerprint, including `Local`. Neither publishes a withdrawal automatically. Require a separate explicit publication for other devices. Preserve the permanent denial across cleanup, deletion and re-enrollment. A fresh enrollment may reuse the name with a new key.

At the approved authorization generation, preview and recheck the device ID, target and exact fingerprints before committing denials, grant changes and audit evidence. Reject stale or unrelated selectors. Stop pending admissions, invalidate tickets and close affected Sessions and dependent resources. Report cleanup per affected identity. Record-wide revocation keeps the existing terminal semantics. A key-only action never marks the other key compromised. If the staged key is revoked, retain the eligible primary. If the primary is revoked, keep a surviving staged key in its previous role under its own existing grants, expiry and local blocks. Do not promote it, inherit the old grants or accept a new proof from the revoked key. Any transition to primary requires explicit reviewed promotion under the existing checks or independently approved replacement. Without another eligible key, deny admission.

Read the Namespace's permanent key revocation directory before ordinary configuration activation, independent of resource selectors and dirty files. Validate the minimal fingerprint, type, scope, version and verification evidence locally. A readable Token alone never authorizes enforcement. Ordinary grant withdrawals follow the individual grant relationship. Missing data is neither withdrawal nor proof of eligibility for a new automatic grant.

Each candidate trusted checkpoint binds a Namespace revocation watermark. Recheck it when deciding automatic admission, including after a new page or concurrent publication. Require the locally verified directory to cover that watermark along the same history, including any newer known denials. A higher number from a conflicting branch cannot establish coverage. If coverage is incomplete, fetch missing records first and defer new automatic trust, including replacement, until verification succeeds. Continue independently valid existing grants and unrelated configuration work. No new lease or online startup check is required.

Persist permanent denials before acknowledging removal. Preserve the revocation evidence on the server indefinitely and keep local rollback protection across detach, restoration and filtering changes. Catch up missed withdrawals on the next authorized sync independently of ordinary configuration conflicts. Offline peers can continue to use valid grants until they receive an applicable withdrawal. Report pending review separately from enforcement.
