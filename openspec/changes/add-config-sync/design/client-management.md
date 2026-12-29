# Client management

## Common operations

Keep CLI as the full management reference. Use the same role-local operations for each client. Preserve the existing actor, capability, generation, audit, idempotency and redaction rules. The server's Web interface handles storage administration separately from these role interfaces.

| Operation | CLI | Desktop | Android | Role Web |
| --- | --- | --- | --- | --- |
| Sources, filters, direction, transport, trust, status | Full | Full | Full | Applicable role |
| Manual setup, invitations and QR display | Terminal QR | Yes | Yes, including scan | Yes |
| Device enrollment, manual review, diffs and conflict resolution | Full | Full | Independent | Applicable role |
| Apply, commit, queue, cancel and push | Full | Full | Full | Applicable role |
| Key management and signing | Full | Native facilities | Platform capabilities | Hand off review |
| Recovery, export and migration | Full | Full | Basic | Basic |

Android users can approve unsigned data, enroll a peer and resolve conflicts without another device. When signing is unavailable, offer cross-device review of a pending proposal. Never expose arbitrary Agent calls, raw keys or a generic signing endpoint through Web, API or MCP. The trusted signer displays the exact scope, target, digest and operation before approval.

## Source controls

Identify each binding by origin and Namespace UUID. Support manual entry and [invitations](access-control.md). Present the proposed endpoint, permissions, expiry, note and independent trust checks. Decline redirects to new origins. Show last successful fetch, next attempt, pending uploads, signature evidence, current activation generation, conflicts and required restart separately. Avoid disclosing credentials in errors and diffs.

| Direction | Inbound resources | Outbound resources |
| --- | --- | --- |
| `pull` | Automatic fetch with local review policy | Disabled |
| `push` | Reconciliation, revocation and continuity checks without importing ordinary resources | Eligible committed work |
| `bidirectional` | Automatic fetch with local review policy | Eligible committed work |
| `manual` | Explicit fetch | Explicit push |

The intersection of Token scope and local filters limits ordinary resource transfers. The permanent revocation directory remains readable under its separate Namespace rule. A single eligible write target can follow policy. For multiple matches ask for one or several destinations and offer to remember that choice locally. Recheck rights every time. Never automatically relay imported content, including a resource converted to local ownership. Explicit republication requires a new scope check, credential projection and appropriate signatures for the destination.

For automatic sources, check at startup, after network recovery and every five minutes by default. Make the interval configurable per source. Keep timers independent. Use capped exponential backoff with jitter on transient errors. Manual checks remain available. Reconcile before pushing. Never bootstrap routing with a candidate awaiting download. Direct HTTPS uses the underlying network by default. System proxy, explicit HTTP or SOCKS5, and current Ingress routing are opt-in. Reject self-capture and recursive provider dependencies before sending credentials. Keep proxy secrets local. No implicit direct fallback.

## Proposed CLI vocabulary

Group new operations under `pathchordctl sync` while preserving existing role selection, control endpoints and manual enrollment commands. Freeze exact arguments and machine-readable output with the local control contract before implementation.

| Action | Observable result |
| --- | --- |
| `status`, `diff`, `history` | Per-source versions, ownership, redacted changes, unresolved dependencies and verification state |
| `fetch`, `pull` | Stage only, or stage and reconcile eligible changes |
| `commit`, `sign`, `push` | Capture an immutable edit, approve reviewed data, send queued work |
| `merge`, `restore` | Review conflicts or explicitly discard edits with an impact preview |
| `export`, `localize`, `detach` | Write selected YAML separately, transfer resource ownership locally or remove an entire source with an impact preview |
| `initialize-signing` | Preview the unsigned head and proposed roots, then request the reviewed Genesis transition |
| `link` | Explicitly rebind one previously unlinked source after reviewing differences, scope and conflicts |

Use [ownership-aware commands](local-workspace.md#ownership-aware-commands) for existing configuration edits. In `config view`, show redacted ownership and pending edits. Include each resource once in validation. Only sync-owned entries block adoption and require `pathchordctl sync localize` first. A matching source association leaves user YAML eligible for normal adoption with its associations preserved. Keep a selected single user file read-only while allowing validated edits to separately managed database resources. Never write an edit back into that single file. After localization, route patches and confirmed deletes directly to the local database transaction without adoption or queueing.

For every explicitly unlinked association record the Namespace UUID and Resource UUID locally. Show explicit unlink state independently of filter matches. Neither a refresh, rename, migration, Epoch change nor local deletion clears it. Use `pathchordctl sync link` after explicit review of the selected source, current contents and local edits. A new UUID at a familiar name requires ordinary collision checks. Rebinding cannot grant identity trust or release stale work automatically.

Pause whole unsent Commits containing an unlinked resource before changing ownership. Preserve audit history and offer cancellation or a separately reviewed replacement with required fresh signatures. Do not split a signed batch in place. For uncertain deliveries query only the original receipt, without retransmitting content. Retain unknown status if the receipt cannot be established.

A combined commit, sign and push action reports each step separately. Retry from the last completed step. Show publication acceptance separately from activation on a device. An operator can select an unsigned directory fingerprint manually without copying it or granting future automatic trust.

## Local operation registry

Extend the [role control registry](../../../specs/ingress-control-plane/spec.md#operation-registry) with the following operations and capabilities. These grants govern local actions. They cannot substitute for a remote Token, signer authority, per-resource rights or interactive confirmation. Restrict discovery and execution to the applicable role, actor and platform. Recheck every operation.

| Local capability | Operations | Boundary |
| --- | --- | --- |
| `sync:read` | `sync.status`, `sync.diff`, `sync.history`, `sync.preview` | Redacted metadata and permitted resource reads only |
| `sync:write` | `sync.fetch`, `sync.pull`, `sync.commit`, `sync.merge`, `sync.restore`, `sync.cancel`, `sync.push`, `sync.export`, `sync.localize`, `sync.link` | Also require underlying grants for affected data and actions |
| `sync:admin` | `sync.configure`, `sync.invite`, `sync.join`, `sync.detach`, `sync.migrate`, `sync.recover` | Source binding, policies, private Token input and lifetime |
| `sync:trust` | `sync.trust`, `sync.review` | Roots, approval policy and identity decisions with explicit local authority |
| `sync:admin` and `sync:trust` | `sync.initialize_signing` | Both permissions on the initiating actor, full-scope Namespace Admin API access and first Owner approval |
| `authorization:write` | `authorizations.remove_source` | Egress only, remove one grant via `remove-source` without detaching the whole source |
| `authorization:write` | `authorizations.revoke`, `authorizations.revoke_key` | Egress only, revoke all current device keys or one explicitly identified fingerprint respectively |

Keep `pathchordctl enroll revoke` device-wide. Add `pathchordctl enroll revoke-key` with device ID and required fingerprint. Preview the affected key set and check it against the current authorization generation on execution. Use the existing cleanup reporting and audit controls for both.

Use the owning role's enrollment or authorization permission in addition to synchronization permissions for peer mutations. Ingress cannot mutate the Egress store. Requiring a signature hands exact content to a trusted client under its own signing policy. Granting local control access never grants generic Agent access.

## Cross-store previews and concurrency

Add a durable `sync` scope alongside configuration, observation and authorization. Retain one `expected_generation` pair in the existing request envelope. Single-store mutations use their owner's generation. For a synchronization action touching multiple stores, use `sync` in the envelope and a `preview_id` in the operation body.

1. The owning role persists a preview binding its opaque ID to the actor, operation, affected sources and resources, exact choices and current sync and affected configuration and authorization generations. Bind the complete persisted source revision, file membership and affected file digests, including changes awaiting reload or restart. Keep these local preconditions distinct from the remote Namespace Revision. Display the impact before confirmation.
2. Submit the preview ID with the approved action and an execution request ID. Recheck authority. Honor matching actor-bound idempotent receipts before treating a retry as a new decision. Reusing a request ID for a different body returns `IDEMPOTENCY_CONFLICT`.
3. Under the same source transaction lock used for persistence, serialize affected writes and recheck the binding, envelope, all generations, persisted revision, file membership and digests before any owner commits. A stale generation or source snapshot returns `GENERATION_CONFLICT` (HTTP 409) without applying changes. Missing or mismatched previews cannot authorize a mutation. Require a fresh preview before changing the approved plan. Reject attempts to force past a multi-owner review.

For detach, pause new work for the source, validate the resulting graph and journal one decision with its grant choices and recovery markers. Serialize affected writes, persist each owner's changes with its receipt and expose the complete result only after durable completion. Following interruption, isolate affected entries and resume the recorded decision idempotently before enabling them. A conflicting intervening change enters local recovery review. Never restore a denied grant or discard a newer revocation to replay an old plan.

## Initialization and review

Show effective Token class separately from SSH key authority. A restriction matching every current resource still makes an Admin restricted. Map `pathchordctl sync initialize-signing` to `sync.initialize_signing`. Require both local permissions before preparing an initialization preview and again on execution. The client must show the selected unsigned head, proposed Owner and optional Recovery Key fingerprints and the absence of any automatic endorsement of old resources. Require explicit first Owner signing on the trusted client and a full-scope Namespace Admin Token for the [Genesis transaction](sync-protocol.md#genesis-transaction). No server Web access to signing keys is needed.

Bind `preview_id` to the actor, source, sync generation, unsigned mode, Namespace UUID, Epoch, previous head or empty baseline, candidate Revision and proposed fingerprints. Use the [ordinary preview checks](#cross-store-previews-and-concurrency) for affected local state. Require the approved preview, request ID, full-scope API access and first Owner signatures on both statements. Never hold a local lock while waiting for the signer or server. A changed base requires fresh review and affected signatures. Reconcile uncertain delivery by receipt before retrying. Honor the original result on an authorized identical retry. Audit attempts, denials and outcomes without secrets.

Expose pending local fingerprint confirmation separately from server mode. Offer later review of individual resources or batches. Pending devices may manually review unsigned data and keep their valid state. No client may offer a downgrade or unsigned formal publication once the server has transitioned.

## Recovery and destination review

Show Namespace UUID, current and proposed Epoch, formal Revision, verified Checkpoint when present, conflicting evidence and retained permanent denials. A routine migration preserves the Epoch. A different Epoch always requires explicit local confirmation before switching, regardless of signature validity or Revision number. Show late device history for reconciliation. Only a full-scope Namespace Admin Token can initiate Namespace recovery. Unsigned recovery requires each device's independent review. Display local denials separately from reports awaiting confirmation. Never automatically introduce a signing key. Keep the prior valid local state and pause affected synchronization while approval is outstanding.

Before destination review, block all outgoing sync data for that target, including drafts, review attachments, signatures, publications, manual uploads and automatic retries. Pause automatic commit and signing. Permit only endpoint and identity checks, necessary history and revocation reads and receipt lookups without resource content, using approved transport and credentials. The separately confirmed archive transfer covers that archive alone. Resume eligible work only after local consent and reconciliation. A persistent unlink still takes precedence.

## Invitations and delivery results

Give synchronization invitations a distinct versioned kind. Reject an Egress enrollment invitation in the sync importer and vice versa before any network exchange. Include the issuer's latest known trusted checkpoint when available. Clearly mark an invitation without an independently verified baseline. Deep links carry non-secret locators only. Supply the redemption secret via separate local entry or protected import. Keep secrets out of URLs, process arguments, logs and ordinary exports. Check for an interactive terminal before creating or displaying a terminal QR invitation.

Track delivery by commit and destination. Report partial success with a nonzero CLI status and per-target accepted, refused or unconfirmed results. Never compensate a successful publication on a different target. On timeout reconcile by receipt lookup. Retry eligible unresolved targets under the same identifier only after rechecking permissions, destination consent, link state and current history. A paused or unlinked delivery permits receipt lookup only. Cancel only unsent work. Retain accepted receipts and reconcile uncertain attempts before claiming cancellation. Report review, signature and activation separately per source.
