# Device pairing and authorization design

## Context

The [proposal](proposal.md) complements the
[shared client experience](../design-cross-platform-experience/design.md).
The existing CLI resolves Egress ID and authorization generation, supports
stage and promote locally and returns a cleanup summary. The Web Gateway
has authorization CRUD but no key rotation routes. Authorization reads
currently combine activity across both accepted fingerprints.

During a local loopback assessment on 2026-12-15, promotion before the
replacement connected retired three Paths and one Session. A duplicate add,
an ID collision and re-enabling a revoked record returned the same sanitized
validation message. These observations motivate the review screens.

## Goals / Non-Goals

Complete offline pairing between a headless server and a phone without a
browser, camera on the server, YAML editing on the phone or private key
transfer. Keep manual CLI operations and explicit verification usable.
Exclude trust on first use, automatic replacement of existing IDs, Egress
server identity rotation, a public management listener by default and iOS.

## Decisions

### Pairing from either side

1. Ingress Settings → Devices shows the effective ID and fingerprint. Offer
   Show request QR, Save request and Copy fingerprint. Preserve configured
   IDs and existing defaults. For a new guided setup persist a generated
   device ID once using 128 random bits encoded in lowercase hex with a
   platform prefix. Display names are editable metadata.
2. Egress Devices → Add accepts a scan, file or manual fields. A headless
   administrator can receive the request file through an existing trusted
   channel. Review the full fingerprint, device ID and selected Egress
   against an independent source. Confirm enrollment at the observed
   authorization generation. Never derive labels or privileges from a scan.
3. Export a connection card with the running Egress identity and operator
   selected reachable endpoints. Explicitly choose advertised addresses,
   since bind addresses may be wildcard, loopback or behind NAT. A server
   can also show this card first, before the device is registered.
4. Ingress scans or opens the card, independently verifies ID and full
   fingerprint, reviews endpoints and saves a candidate Egress resource
   through existing profile validation. Select routing separately. Preserve
   unrelated resources, overrides and active policy until explicit activation.
5. Offer an explicit authenticated connection test. Show separate progress
   for local identity, verified peer, authentication and ready Path. Report
   unreachable, identity mismatch, explicit rejection or unknown according
   to evidence. A timeout alone cannot establish missing enrollment.

### Public exchange format

Use the same UTF-8 JSON object for the file and QR byte payload. Compact JSON
avoids a second base64 expansion. Version 1 uses the following example shapes.
The fingerprint placeholders stand for actual 43-character values.

```json
{"v":1,"kind":"request","ingressId":"phone-1","publicKey":"INGRESS_FINGERPRINT"}
```

```json
{"v":1,"kind":"connection","egressId":"exit","publicKey":"EGRESS_FINGERPRINT","endpoints":[{"host":"exit.example.org","port":7443}]}
```

Reuse the existing TLS fingerprint and Egress endpoint validators. Reject
duplicate keys, unsupported fields, conflicting pins and oversized input
before effects. The artifact carries no executable configuration, provider
URL, private credential, authorization grant or implicit routing rule.

### Headless CLI and printable QR

Proposed commands, separate from existing manual syntax:

```sh
pathchordctl identity request --ingress-id phone-1 --identity-file ingress.key.json --qr
pathchordctl identity request --ingress-id phone-1 --identity-file ingress.key.json --file request.json
pathchordctl enroll add --request-file request.json
pathchordctl enroll export --endpoint exit.example.org:7443 --qr
pathchordctl enroll export --endpoint exit.example.org:7443 --qr --ascii
pathchordctl enroll export --endpoint exit.example.org:7443 --file connection.json
```

The first command reads an existing private identity locally and emits only
public data. Keep Ingress request generation outside the Egress-only
`enroll` namespace. Fetch the Egress public fingerprint from the active
service through an authorized read. Never infer it from a remote handshake.
Use a shared local encoder for both directions. No image viewer, remote QR
API, graphical terminal extension or clipboard is required.

Use QR Model 2 byte mode, correction M, smallest fitting version and four
light modules on each side. For a symbol of side N, the padded side S is
N + 8. ASCII mode uses two spaces for light and two number signs for dark,
requiring 2S columns and S lines. Compact UTF-8 mode packs pairs of module
rows into space, upper block, lower block or full block. Pad the last row
with light modules. It needs S columns and ceil(S/2) lines. Assume normal
monospace cells. Provide explicit inversion for light text on dark terminals
without emitting color control codes. Keep trailing quiet space.

Preflight known terminal dimensions, reserving one column to avoid wrap
and a line for the prompt. Report required size and file alternative before
writing any partial symbol. With redirected output preserve a deterministic
rectangle. Emit diagnostics on stderr. A QR payload exceeding symbol
capacity remains exportable as a file within the document limit.

### Device management and rotation

Show authorization state independently of online, offline or unknown
activity. Filter by label, ID and state. Use one record detail view for
identity, active counts, stage, cancel, promote, disable, revoke and cleanup.
Require full fingerprint review for changes. Distinguish a matching existing
record from conflicting or revoked records without replaying mutations.

Add an authorized projection of primary and staged fingerprints, per-key
active Session and Path counts and freshness. Derive evidence from the
authenticated binding in the live runtime. A staged key with no fresh
authenticated Session gets an offline interruption warning. Keep existing
local `promote-key --yes` automation as an explicit override. Interactive
users confirm the offline impact separately. Console requires explicit
acknowledgment. Bind confirmation to the reviewed generation and staged
fingerprint. Cancel retires only the staged identity. Preserve existing
terminal revocation and independent disable semantics.

Add local `authorizations.cancel_key` and `enroll cancel-key`. On the Egress
gateway expose POST suffixes `stage-key`, `promote-key`, `cancel-key` under
`/api/v1/authorizations/{ingress_id}/`. Use existing authorization writes,
audit, request IDs and authorization generation checks. Keep Ingress routes
absent. Return allowlisted reason codes to authorized actors without echoing
invalid values. Use the same renderer for CLI and Console recovery guidance.

### Optional remote invitation

Keep offline exchange complete on its own. As a separate delivery phase,
allow an administrator to create a short-lived, single-use pairing invitation
on an explicitly enabled protected Egress endpoint. The invitation contains
the connection card, HTTPS exchange URL and a random one-time secret.
Unlike public cards, this is sensitive. Display only through an explicit
reveal including `pathchordctl enroll invite --qr` with the same printable
modes. Require a terminal for secret QR, suppress logging and ordinary
structured exports, and never place a secret in a URL or process argument.

The client verifies the destination, submits a request over authenticated
HTTPS and keeps a separate private receipt for status. Isolate submit and
receipt reads from management APIs. Bound request size, rate and outstanding
requests. Store token digests, expiry and state durably. Consume the invite
atomically on submission. Approval requires an independently verified
request and the existing Egress authorization transaction. The client
receives no management credential. Cancellation or expiry before approval
cannot result in enrollment.

## Risks / Trade-offs

- Dense terminal symbols can fail on narrow screens. Offer compact rendering,
  resize guidance and a lossless file fallback. Verify actual phone scans.
- Existing records may lack per-key evidence during upgrade. Show unknown
  and require explicit offline acknowledgment.
- Concurrent approval and rotation can race. Serialize with authorization
  changes and reject stale reviews. Preserve idempotent recovery.
- Invitations add reachable infrastructure. Keep the exchange off by default
  and independent of both the control bearer and the TLS data listener.

## Migration Plan

Deliver additive evidence and rotation controls, offline CLI and files,
then Console and native pairing. Enable invitations only after isolated
lifecycle tests. Preserve existing IDs and grants. On rollback disable the
exchange, invalidate pending invitations, retain authorization state and
use manual enrollment. Prevent older writers from reopening incompatible
stores or resurrecting consumed tokens.
