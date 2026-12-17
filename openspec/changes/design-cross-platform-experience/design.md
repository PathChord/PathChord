# Cross-platform interaction design

## Context

See the [proposal](proposal.md) and [visual review board](screens.html).
The board uses fictional data and localized interface strings. Its sections
show the desktop client, Android activation review and Egress Console.

Ingress can run with direct routes, ordinary Transit Proxy routes or one or
more Egress targets. A single green connected badge loses this distinction.
The Console currently requests eight resources together, although Egress
supports only a subset. Android screens share a candidate selection.

## Goals / Non-Goals

A user can identify who owns the service, what is active, what a button
will change and how to recover. An operator can distinguish missing evidence
from a measured zero. Preserve independent daemons, explicit enrollment,
independent TLS state per Path and existing authorization boundaries.

Exclude iOS, a FreeBSD desktop, a second routing engine, automatic trust,
new interception modes and changes to machine-readable CLI formats.

## Decisions

### State and information hierarchy

Use this order on the main screen and in accessibility traversal.

| Question | Primary evidence | Display and action |
| --- | --- | --- |
| Is local access running? | Android VPN state or required desktop listeners | Start VPN, start local service, or inspect listener failure |
| What traffic is included? | Active profile, application scope, proxy owner and mode | Show direct, explicit proxy, system proxy or TUN scope with details |
| Which routes can work? | Active policy and fresh target observations | Group by direct, Transit Proxy and Egress. Show ready Paths per live Session |
| Which route did a flow take? | Authorized, redacted flow decision | Show observed action or unknown. Keep target availability separate |
| How recent is this? | Last valid observation and stream health | Timestamp, stale reason and retry for the affected resource |

A direct profile needs no Egress. An idle listener can be ready with zero
Sessions. A mixed profile keeps its local running label when a remote target
fails. Show a warning beside affected routes and the configured failure
behavior. Never infer direct fallback or send a probe without an explicit
operation. Use the same readiness and connectivity predicates as
`pathchordctl is-ready` and `is-connected` for standalone services.

### Shared desktop client

Use one optional Tauri 2 shell with packaged local TypeScript views and a
narrow Rust bridge to the existing typed local management client. Keep
network credentials and control handles out of the renderer. Allow only
named operations with typed arguments and no arbitrary shell, remote page
or filesystem access. Use the existing endpoint selection and actor checks.
This keeps Web Gateway optional. Embedding the operator Console would require
the gateway and expose administrative workflows during routine use.

| Surface | Entry and lifetime | Native behavior |
| --- | --- | --- |
| Windows | Per-user launcher, separate from optional service install | Tray, sign-in preference, Named Pipe, verified proxy account |
| Linux | Desktop entry alongside optional system service | User socket, tray where available, visible window fallback |
| macOS (best effort) | Shared desktop client where available | Private user socket and manual listener configuration |
| Linux and FreeBSD servers | Service manager, CLI, optional Console | No display dependency or desktop autostart |

First launch discovers the selected local endpoint. Show its owner and
configuration source before attaching. A denied or incompatible endpoint
offers diagnostics and never starts a competing process. When absent,
offer an explicit per-user setup using the existing config initializer,
validation and role-specific Ingress executable. Default to a loopback
listener with direct routing. Offer import, subscription setup and Egress
enrollment as separate choices. Preview the public identity fingerprint and
require verified peer material before remote use. Keep imported secrets in
private storage. Invalid imports leave the active graph intact.

The sidebar contains Overview, Profiles, Nodes, Routes, Traffic and Settings. Put
profile selection and a copyable listener address on Overview. Use Nodes
for provider refresh, eligibility and diagnostics. Route edits use the
existing graph validation, revision checks and reload outcome. Distinguish
saved changes from a required restart. Keep detailed operational tables in
Console. The tray offers status, open, scope-specific start or stop,
copy listener and quit. Mirror every action in the window.

Closing hides only when a tray is available. Explicit quit of
an owned instance offers to cancel or stop and restore before exit. Closing
a client attached to an independent service detaches. Show a persistent
notice if that service remains active. Disable automatic sign-in by default.

### Windows proxy ownership

Show the target account and listener before enabling. Use an authenticated
interactive owner and the existing journaled Windows adapter in that user's
Ingress process. A service account cannot represent an interactive desktop
user. For mismatched or unverifiable ownership, fail closed for desktop
activation and offer manual configuration. Keep an existing owner's recovery
path available. Check the stored owner, environment, OS settings and effective
listener before declaring success. Report pending restoration across restart.
Never grant broader pipe access or let a remote bearer choose a Windows user.
Linux, FreeBSD and any macOS client present listener copy instructions without activation.

### Android and tablets

Keep Compose and the private app bridge. Compact navigation has Overview,
Nodes, Routes, Traffic and Settings. Put Profiles and App scope in Settings
and link both from Overview. Keep metered network choices and allowance in
Traffic. A permission denial returns to the draft with a retry action.

All activation entry points review the same frozen selection. Compare active
and candidate profile names, application mode and count, ordered rule
changes and expected interruption. Confirm the exact reviewed revision.
Recheck after OS consent. If it changed, reopen review. Cancel preserves
the running profile and edits. A failed restart reports the actual recovered
state with actions for the failed step. A removed package opens App scope.
Keep unsaved rules in app-private memory across rotation and ask before
discard. Never put sensitive YAML in saved instance state.

At 600 dp use a navigation rail. Allow list and detail panes when both fit
at the selected font scale. Preserve selection, scroll and focus when folding
back to a single pane. Pair nodes with diagnostics, rules with the editor,
profiles with identity, apps with scope and usage with its time series.

### Operator Console and terminal

Derive role and allowed reads from authenticated gateway metadata. Use a
minimal authenticated capability response if status lacks these fields.
The gateway derives grants from its dispatcher and authenticated principal.
Authorize every operation again at execution. Older endpoints with unknown
role show status and a compatibility hint, with writes unavailable.

| Shared | Ingress | Egress |
| --- | --- | --- |
| Overview, Sessions, events, diagnostics | Nodes, subscriptions, rules, connections, listeners, supported system proxy | Authorizations, key rotation, Paths, capacity and admission |

On Egress, select a record to see its public identity, state and affected
Sessions. Separate reversible disable from terminal revoke. Confirm target
and cleanup impact, render the returned cleanup summary and block deletion
until eligible. Use the same explicit target review for subscription deletion.
Move token entry into an authentication panel. Clear prior data on role,
endpoint or principal change and warn before losing drafts.

Fetch visible resources independently. Each carries scope, request sequence,
observation time and last successful value. Drop late results after context
switches. On failure mark that panel stale immediately or unknown if empty.
Clear protected values on access loss. Preserve explicit stale status from
the source. Show last successful refresh separately from observation time.
An SSE error or clean EOF marks live updates interrupted. Reconnect with
bounded backoff and resynchronize authorized snapshots on return. A resumed
stream alone cannot clear stale labels. Refresh must preserve editor drafts.

Use a drawer at narrow widths and cards with expandable details for tables.
Overview prioritizes actionable failures, rates, Path availability, capacity
and recent events. Derive rates only from comparable samples with positive
elapsed time. Leave a gap across resets. CLI human status follows the same
ordering with plain text recovery commands. Preserve flags, exit codes,
structured envelopes and existing Grafana metric definitions.

### Visual language and accessibility

Use the Android deep teal (#006B60) for primary actions, mint accents on
dark surfaces, neutral backgrounds, a 4 px spacing unit and 16 px card
padding. Use 16 px body text, 24 px section titles and tabular numerals for
counters with native scalable equivalents. Reserve amber and red for warnings
and failures. Pair every color with text and an icon. Keep charts labeled
with units, interval and a readable text summary.

Provide English and Simplified Chinese, light and dark themes, visible focus,
keyboard operation, screen reader names, reduced motion and 48 dp touch
targets on Android. Announce state transitions once and suppress continuous
counter announcements. Return focus to the initiating action after dialogs.

## Risks / Trade-offs

- WebView packaging adds host dependencies. Verify offline startup, keyboard
  focus and native accessibility on each OS before publishing the client.
- A service-owned proxy can confuse a desktop user. Expose the account and
  manual fallback even when administrative service control is available.
- An outdated Console can retain stale values. Scope caches per principal,
  label ages and remove inaccessible values immediately.

## Installation and recovery

Ship status isolation and account checks first, then Android review and
Console layouts. Validate Windows packaging before Linux. Keep
desktop installation optional. Acceptance targets fresh installations.
On removal restore owned proxy state, stop
owned processes, remove login registration and retain user configuration.
Existing services and CLI remain independently usable.
