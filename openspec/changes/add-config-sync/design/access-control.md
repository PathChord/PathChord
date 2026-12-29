# Access control and invitations

## Distinct authorities

The Sync Server uses capability Tokens without user accounts. HTTPS protects transport. The server and readers can see uploaded content, including credentials a client explicitly elected to publish. Filtering on a client alone offers no confidentiality against another holder of its Token.

| Credential | Authority |
| --- | --- |
| Instance Root Token | Create and delete Namespaces, configure quotas and retention defaults, reset Namespace Admin access |
| Namespace Read Token | Read allowed resources, permitted history, differences and exports |
| Namespace Write Token | Read and submit permitted changes, including pending unsigned revisions |
| Namespace Admin Token | Manage that Namespace, Tokens, invitations and storage policy within instance limits, with resource access subject to scope |
| Owner, Admin or Recovery SSH key | Exercise the corresponding client-verified signing privilege independently of API access |

The Root Token can bootstrap or reset Namespace administration. Creating an invitation always requires a Namespace Admin Token. An SSH key grants no API access. Owning the host does not confer signing authority. Keep the two meanings of Admin distinct in UI labels. A Namespace administrator with access to credential issuance is a privileged operator, even for unsigned data.

## Bootstrap and lifecycle

Supply the Root Token through a deployment secret or generate it during explicit initialization. Never embed it in a frontend bundle or image. Default to no anonymous creation. Optionally initialize a default Namespace and initial administrator access exactly once. A normal restart preserves the UUID, data and all access decisions.

Mint individual device Tokens with a name or device note, permission level, optional restrictions and expiry. Use independent unguessable secrets and retain verifiers. Return bearer secrets only at issuance and omit them from inventory, diagnostics, exports and logs. Management actions identify the specific Token by a non-secret ID. Check revocation and expiry on every access, including retries. Restrict delegated access to the issuer's authority. If a requested scope cannot be shown to fit the issuer's limits, reject it.

## Scope enforcement

Scope defaults to the whole named Namespace. Constrain access by resource kind, name, resource `metadata.namespace` and label selector. Combine the Token restriction and client filter by intersection. A resource's UUID, an old cursor, a previous invitation or a guessed URL never grants implicit access.

1. Authenticate, resolve the Namespace and authorize the operation before looking up visible data.
2. Apply scope to manifests, individual objects, changes, tombstones, proofs, history, diffs, pins and exports. For history check the requested revision's metadata and current visibility. Require both sides for diffs. Use retained scope evidence for deleted entries. If visibility cannot be proven, omit the entry.
3. For creation check the candidate. For modification including rename or relabel, require access before and after. For deletion check the previous record. Reject the whole write if any item exceeds scope.
4. Return only authorized records, with independent inclusion proofs. Omit hidden membership lists, object names, labels, counts of hidden matches and descriptive errors revealing hidden objects. Scope pagination and cache validators to the caller's view. Invalidate stale views on permission changes. Avoid distinguishing a hidden identifier from a missing one.
5. Preserve the transaction boundary in storage. The visible subset can be applied only after local dependency checks. A missing dependency may suspend a group without granting a wider read.

After loss of access, clients retain local data and pause affected synchronization. Where loss can be established, display the reason and offer explicit cleanup or conversion. Where an entry simply disappears from a filtered result, infer neither deletion nor revocation. Recheck versions and pending publication rights when access returns. No API operation can recall credentials already disclosed.

## Invitations

A Namespace Admin chooses the resulting permission and allowed resource range, Token lifetime and device note. Generate a separate short-lived single-use invitation credential. Support manual connection setup as well as QR, terminal QR, deep links and invitation files. Bind the invitation to the expected HTTPS origin and Namespace UUID. Avoid any persistent Token in an invitation, URL, log or browser history. Treat the temporary invitation itself as sensitive.

The issuer can list and cancel outstanding invitations. In one durable operation check expiry, cancellation, scope and non-use, consume the invitation and issue one independent device Token. Concurrent redemption, replay or redemption of a cancelled invitation cannot create another Token. If a reply is lost, allow the administrator to revoke the issued Token and replace the invitation. Cancelling an invitation does not revoke a previously issued device Token.

The inviting client can attach known Owner and Recovery Key fingerprints and a trusted checkpoint baseline. A server-generated invitation alone supplies no independent evidence of identity. Verify fingerprints locally through a trusted channel and reject any checkpoint rollback. Keep automatic trust permissions at their local defaults. An unsigned Namespace remains usable through manual review. Exchanging an invitation never enrolls a device for traffic access.
