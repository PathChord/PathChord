# Resource selection and reconciliation

## Identity and provenance

Use the pair of stable sync Namespace ID and resource UUID to follow a resource across revisions. For a new resource allocate a UUID per target Namespace at the first local commit, before signing or uploading. Persist the association in the sync database outside YAML. Imported resources retain their assigned UUID. Preserve the existing configuration key `(metadata.namespace, kind, metadata.name)` and reference rules. A sync Namespace can contain many configuration namespaces. An explicitly recognized rename or move keeps the UUID and submits dependent reference changes atomically. Ask before associating an apparent file deletion and addition with the same UUID. A recreated resource cannot inherit authorization from an older resource with the same name.

Track each source's UUID, base revision, accepted digest, trust evidence and last applied revision independently. Compare canonical portable content including ordered lists, excluding envelope bookkeeping. Never infer equivalent local secrets from matching references. Coalesce identical definitions at the same configuration key into one graph entry with multiple owners. If local-only bindings differ, require explicit resolution. Never emit two declarations or prefer file order. Retain the current configuration on divergence. Offer keeping local content, choosing a source or saving a new resource with checked references. An optional remembered binding selects that source for the key locally. It grants no upload, credential or trust rights. A competing user-owned YAML declaration requires an explicit local edit before a conflicting remote definition can become active.

## Portable fields

Maintain a client-side schema inventory pairing field classification with the first supported version for each role and feature. Check nested structures, discriminated variants, defaults and dynamic maps. CI compares inventory coverage against the configuration model and rejects omissions. At runtime deny unclassified fields in both directions. Quarantine unsupported payloads for inspection without projecting them onto the running schema.

| Class | Examples | Transfer rule |
| --- | --- | --- |
| `portable` | Routing rules, rule sets, TrafficPolicy, Egress descriptors, DNS policy, manual nodes | Include selected declarative fields after validation |
| `sensitive` | Entire Subscription definitions, proxy credentials and other approved credentials | Separate local opt-in per source and credential type |
| `local` | Binds, listeners, TUN, system routes and DNS capture, interfaces, paths, management endpoints, sync settings | Preserve existing local values outside the portable payload |
| `secret` | Device and administrator private keys, Sync Server Tokens, local management credentials | Never transfer, even with an opt-in |

Apply the Subscription gate before projecting fields. By default skip the whole resource in both directions, including its own metadata, URL, filters and refresh policy. Do not generate a placeholder, tombstone or partial definition. Opt-in covers the complete portable definition and required authentication data together. Preserve the existing Subscription schema and URL validation. Materialize credentials in the existing private store using local bindings. No new URL reference is introduced. If safe representation is impossible, withhold the resource and report why. Source-local paths and forbidden secrets always stay local.

Each Ingress fetches and validates its own region-dependent content. Exclude raw responses, imported nodes, expiration and refresh receipts. Exclude preferences including pins and selected Egress, operational toggles, health, scheduling decisions, statistics, Session, Path and Stream state. Keep private engine documents under existing credential handling. Keep source selection, forced disable, trust settings and credential approvals local.

Before enabling a sensitive class, warn that the server and eligible readers can see the values. HTTPS protects transport. Signatures provide no confidentiality. Scrub excluded values from manifests, diffs, conflicts and diagnostics as well as payloads. Inspect embedded URLs, query parameters and nested options. If separation is unreliable, skip the entire resource with a diagnostic.

For sensitive resources other than Subscription, apply the selected strategy.

- `reference` (default) carries a logical requirement without the value or a host path. Match it to an existing private binding or request local input. Keep incomplete resources outside the active graph. An omitted value never clears a credential. Local input stays local unless sharing is separately enabled.
- `skip` excludes the resource when any required sensitive class is denied. Exclusion never emits a deletion.

Bind each local credential to its approved destination including host, port, protocol, authentication method, permitted request origins and TLS verification conditions. Before any test, fetch or connection using a changed scope, require local confirmation or replacement credentials. Continue enforcing existing provider origin constraints. No signature can widen scope. Keep the previous valid configuration active while pending.

## Egress admission

Retain complete Egress descriptors including `publicKey` and optional `nextPublicKey`. Treat each fingerprint as an input to [identity review](identity-sync.md). A signed configuration update alone cannot admit a new or replacement identity. Preserve the descriptor for inspection and editing while denying connections without effective trust. End affected connections immediately on loss of the last effective grant, independently of graph reload and restart requirements.

## Selection and compatibility

1. Intersect Token permissions with local selectors for kind, name, configuration namespace and labels. Explicit exclusions win. Allow local settings to narrow access. Do not infer deletion from changed visibility. Fetch the independent permanent key revocation directory with valid read permission regardless of resource selectors.
2. Derive the minimum SemVer per applicable role from all used fields and enabled features. A user may narrow that range. If metadata is incomplete, restrict to a known compatible producer build or withhold automatic selection. Include ranges in signed metadata. An absent range adds no restriction.
3. Process deletion and revocation barriers before choosing history. One commit may contain several independent atomic groups. For each group, select the newest eligible group revision whose complete authorized view meets all member version constraints and applied floors. Verify each visible change against accepted trust history. Never split a group to bypass incompatibility, missing pages, evidence, consent or local exclusions. Keep pending unsigned candidates separate for manual review. Re-evaluate on client upgrade. Never revive deleted state, apply an older local revision or silently use an unsupported candidate.
4. Resolve dependencies against existing valid local resources first. Never initiate a fetch from another source. For missing dependencies, use the source's `prompt` default to show what would be included, `strict` to stop or `include` to fetch permitted dependencies automatically. On unattended hosts a prompt remains pending. Respect exclusions, Token scope and local approval even for transitive dependencies. A visible resource can contain a reference to a hidden dependency. Preserve that name as authored, using only permitted data and local bindings for resolution. No extra disclosure follows from the reference.
5. Activate dependent changes together, including renames. Satisfy all version and reference constraints. Pause incomplete groups. Independently eligible groups can proceed in a complete valid graph. A restart-only edit holds the whole candidate containing it. Leave the last valid generation active.

For example, if A2 and B2 are one visible atomic update and only A2 is compatible, use A1 and B1 together only if that earlier group still clears both floors and all barriers. Never assemble A2 with B1 in this case. If B is outside Token scope, verify the complete visible group and require local dependencies to satisfy its references. If no group qualifies, retain the last still-valid state and report the reason.

## Merge and deletion

Three-way comparison uses the last shared base, local changes and the selected remote version of that lineage. Only merge normal configuration changes known to commute, such as identical changes or independent compatible mapping edits. Require review for unknown semantics, ambiguous ordered rule edits, conflicting fields, deletion versus modification, missing bases and any identity, authorization or administrator conflict. Revalidate the complete result and create a new unsigned revision. Do not inherit signatures or automatically sign an automated merge. Keep divergent source ownership decisions separate from same-lineage merge.

A tombstone explicitly names the former UUID and revision. Automatic application of a trusted signed configuration deletion has a separate local switch per source, off by default. Require manual confirmation for unsigned deletion. Retain local edits as conflicts and reject dangling references. Remove only that owner's association if others remain. Preserve deletion evidence across compaction so a stale replica cannot recreate the resource by pushing its old base. Local restoration needs no signature. Publishing restored content creates a forward revision that may await review or be approved manually in an unsigned Namespace. Restoring trusted publication requires a fresh signature. Explicit recreation starts a new lifecycle. Neither operation can undo permanent key revocation.
