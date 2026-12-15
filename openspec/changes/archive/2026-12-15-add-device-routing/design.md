# Device routing design

## Context

An Android profile owns a single TUN. The runtime normally evaluates Egress rules, ordinary proxy rules and then fallback. An Egress shares one Session across flows.

## Goals / Non-Goals

Let users combine app and destination predicates with a final exit. Preserve existing behavior when no override matches. Exclude per-flow Transit pinning inside an Egress, payload inspection and changes to remote peers.

## Decisions

Store ordered rules and optional binary geodata in private device storage separate from YAML. Compile before activation and keep rules immutable for the active VPN. Use Android connection ownership for TCP and UDP where available. Resolve packages only for rules that need them. Use observed, unexpired DNS names as hints for classification and preserve the original target IP. Make the selected exit strict, with explicit groups eligible for normal pre-admission ranking. Count matches independently of connection success.

## Risks / Trade-offs

Android 9 lacks owner lookup. Package visibility, shared UIDs, encrypted DNS, cached answers and shared IP addresses limit attribution. Missing facts do not satisfy dependent predicates. Users can append a reject rule for unmatched traffic. DNS hints are shared by the active VPN and cannot authenticate a destination. Device geodata imports require bounded parsing and explicit activation.

## Standalone Console

Use a shared draft with two representations. Expose only EgressRule, ProxyRule and FallbackPolicy with identity and spec, plus configured target names. Device-local Android settings remain separate. Validate draft conversions against the complete persisted graph. Preserve labels and annotations for unchanged identities. Rewriting a changed YAML document may affect formatting and comments. Reject aliases in routing documents and changes spanning more files than the transaction can commit.

Require a bearer token even on loopback. Grant write capability only for an explicit opt-in and check that it remains enabled in the source. Check a hash of the entire source under the configuration transaction lock before replacing rules. Use the normal watcher for activation. Preserve drafts on conflicts and distinguish persistence from live activation.
