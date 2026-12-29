# Access control and invitations

## Distinct authorities

The Sync Server uses capability Tokens without user accounts. HTTPS protects transport. The server and readers can see uploaded content, including credentials a client explicitly elected to publish. Filtering on a client alone offers no confidentiality against another holder of its Token.

| Credential | Authority |
| --- | --- |
| Instance Root Token | Create and delete Namespaces, configure quotas and retention defaults, reset Namespace Admin access |
| Namespace Read Token | Read allowed resources, permitted history, differences and exports |
| Namespace Write Token | Read and submit permitted changes, including pending unsigned proposals |
| Restricted Namespace Admin Token | Manage permitted resources, issue bounded Tokens and invitations, and revoke its own delegated Tokens |
| Full-scope Namespace Admin Token | Manage all Namespace Tokens, invitations and retention within instance limits, authorize complete archive operations, initialize signing and initiate Namespace recovery or Epoch changes |
| Owner, Admin or Recovery SSH key | Exercise the corresponding client-verified signing privilege independently of API access |

Both Admin variants use the same API permission level. Only a Namespace Admin Token with no configured or inherited resource restrictions is full-scope. Evaluate the stored grant at execution, including queued jobs and retries. A selector matching every current resource still restricts the issuer. A client's local selection does not change its Token classification. An unrestricted Read or Write Token cannot perform Namespace administration.

A restricted Admin can contribute permitted evidence to disaster recovery. Only a full-scope Namespace Admin Token can initiate recovery or an Epoch change. A signed Namespace still requires the appropriate signing authority. In an unsigned Namespace the full-scope operator initiates manual recovery. No operation grants signing authority or introduces an Owner automatically. Every device reviews the recovered state independently and explicitly confirms any Epoch switch. Preserve locally confirmed permanent revocations. Review unsigned withdrawals from other devices independently.

The Root Token can bootstrap or reset Namespace administration. Creating an invitation always requires a Namespace Admin Token. An SSH key grants no API access. Owning the host does not confer signing authority. Keep the two meanings of Admin distinct in UI labels. A Namespace administrator with access to credential issuance is a privileged operator, even for unsigned data.

## Bootstrap and lifecycle

Supply the Root Token through a deployment secret or generate it during explicit initialization. Never embed it in a frontend bundle or image. Default to no anonymous creation. Optionally initialize a default Namespace and initial administrator access exactly once. A normal restart preserves the UUID, data and all access decisions.

Mint individual device Tokens with a name or device note, permission level, optional restrictions and expiry. Use independent unguessable secrets and retain verifiers. Return bearer secrets only at issuance and omit them from inventory, diagnostics, exports and logs. Management actions identify the specific Token by a non-secret ID. Check revocation and expiry on every access, including retries.

A restricted Admin can issue Read, Write or restricted Admin Tokens and invitations only within its grant. Persist the effective restrictions on every descendant, including a Token issued by redemption. Never let omitted child restrictions create an unrestricted Token under a restricted issuer. Check containment independently of current resource matches and reject requests when containment cannot be established. A restricted Admin may revoke its own delegated Tokens but cannot manage unrelated issuers' Tokens.

### Delegation lifetime

Record each issuance edge by stable issuer and child IDs, including invitation redemptions. Freeze the issuer class at issuance so later reclassification cannot change an existing relationship. Check the current effective grant for every new issuance. Keep this lineage separate from administrator SSH keys and device enrollment.

| Issuer at issuance | Lifetime of an issued Token | Effect of later changes to issuer |
| --- | --- | --- |
| Full-scope Admin | Independent expiry, including permanent access | Expiry, reset, ordinary revocation or narrowing leaves issued children unchanged |
| Restricted Admin | Absolute expiry no later than the issuer's effective deadline, permanent only with an unbounded chain | Expiry or revocation invalidates all dependent descendants. Narrowing immediately reduces their effective grants |

For a restricted edge, check every dependent ancestor and stop at the independent issuance boundary. Reject an excessive lifetime or wider grant before issuing. Carry inherited bounds on permissions, selectors and expiry even when a child's own filters are removed. Persist reductions through the branch before allowing access under changed policy. An empty selector intersection permits no ordinary resources. The separate read rules still apply to a valid reader. Later removal of ancestor filters or extension of an expiry cannot restore lost rights. A new grant requires fresh authorization.

A full-scope Admin can explicitly revoke a target together with all historical descendants across independent edges. Ordinary revocation always enforces the mandatory dependent cascade. For example, resetting full-scope A leaves its child restricted B active. Revoking B invalidates B's entire dependent subtree. Selecting a full cascade against A also reaches B and its descendants. Invitations from invalidated issuers can no longer be redeemed. None of these operations withdraws already accepted local configuration or traffic grants.

Before revocation expose the permitted lineage and impact of mandatory and optional cascades. Distinguish directly issued credentials, further descendants and pending invitations. Confirm the selected scope, recheck it against concurrent issuance and record the actor, targets, affected IDs, reason, time and outcome without bearer secrets. Restrict inspection to the authorized management scope.

## First signing authority

Require both full-scope Namespace Admin access and the initial Owner's signatures. Root access, an Admin SSH key or a scoped Token alone cannot initialize signing. The trusted client verifies the current unsigned head, selects the initial Owner and optional Recovery Key and submits a signed initialization Commit plus a separately signed Genesis Checkpoint. Bind the transition to the Namespace UUID, Epoch, unsigned mode, expected formal head or explicit empty head, candidate Revision and proposed authority. Only Genesis has no parent Checkpoint.

Recheck the Token, mode and head at the transaction boundary. Commit the mode change, initialization record, Revision, Genesis Checkpoint, authority metadata and receipt together. On contention require a fresh read, review and affected signatures. An old-mode request arriving after initialization cannot publish unsigned. Preserve unsigned history, grants, permanent revocations and pending proposals. Initialization approves no historical resource. Clients verify the signatures and independently confirm the initial fingerprints. Separate reviewed publications can sign resources individually or in batches. No in-place downgrade is available, including through a Token reset or restoration of an earlier unsigned backup.

## Scope enforcement

Scope defaults to the whole named Namespace only in the absence of inherited restrictions. Constrain access by resource kind, name, resource `metadata.namespace` and label selector. For ordinary resources determine the Token-authorized view first, then narrow it with client filters. The [verification evidence](#minimum-trust-evidence) and permanent key revocation directory have separate read rules below. A resource's UUID, an old cursor, a previous invitation or a guessed URL never grants implicit access.

1. Authenticate, resolve the Namespace and authorize the operation before looking up visible data.
2. Apply scope to manifests, individual objects, changes, tombstones, proofs, history, diffs, pins and exports. For history check the requested revision's metadata and current visibility. Require both sides for diffs. Use retained scope evidence for deleted entries. If visibility cannot be proven, omit the entry.
3. For creation check the candidate. For modification including rename or relabel, require access before and after. For deletion check the previous record. Reject the whole write if any item exceeds scope.
4. Return authorized objects intact, including any referenced names in their content. Supply independent inclusion proofs even when their structure reveals the batch shape. Never enrich the response with hidden object details, membership lists, labels, statistics or descriptive errors revealing hidden objects. Scope pagination and cache validators to the caller's view. Invalidate stale views on permission changes. Avoid distinguishing a hidden identifier from a missing one.
5. For each returned atomic group compute whether client filters omitted any Token-authorized members. Convey that truncation separately from page completion. The flag concerns only the authorized group. It never describes hidden members. Invalidate the view on a filter change as well as a permission change.

If a Token permits only A from group A/B, returning A completes the authorized group. The client can use a suitable existing local dependency. If the Token permits both and client selection excludes B, returning A marks that group as truncated. Hold activation even when a local B exists. Only a complete permitted selection may resume that group. Do not expose excluded contents, names or counts through the marker.

After loss of access, clients retain local data and pause affected synchronization. Where loss can be established, display the reason and offer explicit cleanup or conversion. Where an entry simply disappears from a filtered result, infer neither deletion nor revocation. Recheck versions and pending publication rights when access returns. No API operation can recall credentials already disclosed.

## Archives and resource exports

A scoped resource export obeys ordinary visibility and cannot serve as a migration archive. Require a full-scope Namespace Admin Token for complete backup export and one on the destination for import. When provisioning a new target, the instance Root Token creates the matching Namespace and bootstraps its administrator before that administrator authorizes import. A restricted caller cannot bypass filtering through an archive endpoint. Export the complete retained history, current state, Epoch history, highest assigned Revision per Epoch, retained Commit receipts, pending proposals, pins, original signatures, trust transitions, checkpoints, recovery evidence and permanent denials. Never include private keys, API Tokens, their verifiers, invitation credentials, local management credentials or device-local settings. Reissue access on the destination.

Before export and again before transferring an archive to an import destination, warn the operator about sensitive data including subscriptions and proxy credentials in current, historical and pending records. Identify the destination and require an explicit decision before the first archive byte leaves the source for that destination. Cancellation transfers nothing. Never silently filter a migration archive. Confirming archive transfer does not authorize later client uploads. Before destination review finishes, block all outbound resource data, including drafts, review attachments, retries and signed publications. Permit approved connectivity checks, baseline reads and authorized receipt queries by identifier only. A query never replays the original body. The same receipt-only rule applies to uncertain writes after local unlinking. Keep explicit unlink decisions across migration and Epoch changes. Device reconstruction remains a separate recovery procedure.

## Minimum trust evidence

Every valid Namespace reader, including a restricted reader matching zero ordinary resources, can retrieve the public evidence necessary to establish and maintain its verification chain. Include Genesis and its initialization statement, required public keys, scoped signing authority grants and withdrawals, Owner succession, Recovery Key transitions, applicable recovery and Epoch decisions, Checkpoint continuity and the necessary proofs. Include only the baseline commitments needed to verify prior state. The client must still confirm initial fingerprints locally.

Separate these statements from ordinary resource history. Deliver references, commitments and authorized proof material without embedded hidden records. Do not expose unrelated administrator details, device lists, private keys, management notes, Tokens, credentials or hidden resource metadata. Recheck the reader's authority on every page. A revoked or expired Token cannot fetch further evidence. Missing links suspend affected automatic acceptance without replacing the previous trusted baseline.

## Permanent key revocation directory

Maintain one independent directory per Namespace. Every valid Namespace Token with read access, even one matching no ordinary resources, can retrieve the directory. Apply ordinary write authorization to submissions. Neither filtering nor a read grant confers signing authority. Return only fingerprint, revocation type, scope, version and necessary verification material. Do not attach device names, tags, notes, addresses or links to hidden identity records. Keep ordinary grant removals on the scoped grant history path.

Fetch permanent revocations before applying ordinary updates. Check the directory independently of the filtered manifest, including when the ordinary ETag matches. A client enforces verified denials despite dirty files, keeps local scope and approval controls, and never infers clearance from a missing record. Expired or revoked Tokens cannot read the directory. Loss of access preserves known denials and existing offline policy.

## Invitations

A Namespace Admin chooses the resulting permission and allowed resource range, Token lifetime and device note. Generate a separate short-lived single-use invitation credential. Support manual connection setup as well as QR, terminal QR, deep links and invitation files. Bind the invitation to the expected HTTPS origin and Namespace UUID. Use a versioned synchronization invitation distinct from Egress pairing. Reject the wrong type before exchange. Deep links carry only non-secret locators. Provide the single-use secret through local entry or protected import and send it in the HTTPS redemption body. Keep it out of URLs, logs, process arguments and browser history. Require an interactive terminal before creating or displaying a secret-bearing terminal QR code. Never include a reusable Token in the invitation.

Bind each invitation to the issuer ID, promised grant, expiry and issuer class. Keep its redemption deadline distinct from the resulting Token lifetime. At redemption require the original issuer to remain active and authorized to offer the promised grant. Recheck every applicable ancestor, current scope and requested absolute Token expiry. Apply the stricter of the original and current authority. A restricted invitation cannot become independent through later expansion. If the requested lifetime now exceeds the available time, refuse redemption without silently changing the grant. A reset or replacement issuer cannot inherit a pending invitation.

The issuer can list and cancel outstanding invitations. In one durable operation check expiry, cancellation, scope and non-use, consume the invitation and issue one individually revocable device Token with the checked delegation relationship. Concurrent redemption, replay or redemption of a cancelled invitation cannot create another Token. If a reply is lost, allow the administrator to revoke the issued Token and replace the invitation. Cancelling an invitation does not revoke a previously issued device Token.

An inviting client must include known Owner and Recovery Key fingerprints and its latest known trusted checkpoint baseline when available. Mark invitations without an independently trusted baseline as unverified, including those generated solely by the server Web interface. A server-generated invitation alone supplies no independent evidence of identity. Verify fingerprints locally through a trusted channel and reject any checkpoint rollback. Keep automatic trust permissions at their local defaults. An unsigned Namespace remains usable through manual review. Exchanging an invitation never enrolls a device for traffic access.
