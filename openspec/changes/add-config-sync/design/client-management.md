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
| `push` | Only reconciliation and continuity checks needed for publication | Eligible committed work |
| `bidirectional` | Automatic fetch with local review policy | Eligible committed work |
| `manual` | Explicit fetch | Explicit push |

The intersection of Token scope and local filters limits all operations. A single eligible write target can follow policy. For multiple matches ask for one or several destinations and offer to remember that choice locally. Recheck rights every time. Never automatically relay imported content, including a resource converted to local ownership. Explicit republication requires a new scope check, credential projection and appropriate signatures for the destination.

For automatic sources, check at startup, after network recovery and every five minutes by default. Make the interval configurable per source. Keep timers independent. Use capped exponential backoff with jitter on transient errors. Manual checks remain available. Reconcile before pushing. Never bootstrap routing with a candidate awaiting download. Direct HTTPS uses the underlying network by default. System proxy, explicit HTTP or SOCKS5, and current Ingress routing are opt-in. Reject self-capture and recursive provider dependencies before sending credentials. Keep proxy secrets local. No implicit direct fallback.

## Proposed CLI vocabulary

Group new operations under `pathchordctl sync` while preserving existing role selection, control endpoints and manual enrollment commands. Freeze exact arguments and machine-readable output with the local control contract before implementation.

| Action | Observable result |
| --- | --- |
| `status`, `diff`, `history` | Per-source versions, ownership, redacted changes, unresolved dependencies and verification state |
| `fetch`, `pull` | Stage only, or stage and reconcile eligible changes |
| `commit`, `sign`, `push` | Capture an immutable edit, approve reviewed data, send queued work |
| `merge`, `restore` | Review conflicts or explicitly discard edits with an impact preview |
| `export`, `detach` | Write selected YAML separately or preview and change ownership |

A combined commit, sign and push action reports each step separately. Retry from the last completed step. Show publication acceptance separately from activation on a device. An operator can select an unsigned directory fingerprint manually without copying it or granting future automatic trust.
