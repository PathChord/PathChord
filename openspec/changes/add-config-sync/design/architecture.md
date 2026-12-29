# Architecture and failure boundaries

## Scope

An operator can distribute portable configuration, share a public-key directory or use both independently. Adding a source starts outbound management traffic only. No new participant joins Ingress to Transit Proxy to Egress forwarding. Synchronization leaves per-Path TLS, Session, Stream and wire formats unchanged.

```text
Local YAML or client edit -> validation -> local commit -> optional signature
                                                |
                                         authorized push
                                                v
                   Sync Server -> Namespace storage and review history
                                                |
                                      scoped pull and proofs
                                                v
Device staging -> trust and conflict checks -> complete graph or role grant
                                                |
                              local activation and offline operation
```

The server may lose, delay or falsify stored data. Explicitly shared credentials are readable there. Signatures permit limited automatic acceptance. They cannot guarantee secrecy or freshness of unseen data. Local review can authorize unsigned data without delegating future authority.

## Ownership boundaries

| Boundary | Decision owner |
| --- | --- |
| Instance administration | Root Token controls Namespace lifecycle and operational limits |
| Namespace storage | API Tokens grant independent, revocable read and mutation scopes |
| Signed statements | Locally verified Owner, Admin and Recovery keys authorize specific operations |
| Runtime | Each role validates local policy, references, credentials and compatibility before activation |

Each source binds an HTTPS origin to a stable sync Namespace UUID, independent of display name and YAML `metadata.namespace`. Several distinct Namespaces can be active across hosts. One UUID cannot use two active origins. A server move preserves the Epoch. A recovery Epoch changes version identity without resetting Namespace trust, resource associations or explicit exclusions. A localized resource stays unlinked across both events until a manual link. Each source has independent local access, transport, review and trust settings. None of these decisions travel with a resource.

Share client models and validation across role-local adapters. Ingress publishes a complete validated graph and honors existing subscription ownership. Egress reconciles grants through its authorization store and generation checks. Keep local credentials, administrative access checks and restart boundaries intact. Neither daemon links the other runtime. Keep sync dependencies outside the protocol core. Cross-role process checks belong in the test-only end-to-end package.

## Worked example

A laptop publishes a routing rule and a manually configured proxy with a local credential reference. An Android device verifies a trusted signature but lacks the credential. Both resources wait until the binding is supplied and the candidate validates. Unrelated groups continue. A subscription requires its own explicit sharing consent for the entire definition. Without it the publisher omits even the subscription metadata. Each Ingress fetches its own subscription contents. When the server goes offline, routing and enrollment continue. After reconnect, the device reconciles remote changes before sending queued work.

A new phone can publish its fingerprint. This creates a directory candidate. Only local review or an authorized signature plus explicit local automatic trust can enroll it. If that phone is later stolen and its compromise published, each reader checks the separate Namespace revocation directory even if its ordinary resource filters exclude the phone. A locally revoked fingerprint stays blocked after record deletion and restart. Local revocation alone publishes nothing.
