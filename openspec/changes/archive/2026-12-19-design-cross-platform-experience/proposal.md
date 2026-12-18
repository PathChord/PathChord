# Cross-platform client and operator experience

## Why

A running VPN, a usable listener, an available Egress and a proxied request
answer different questions. Today one failed Console request can leave old
success indicators visible. A pending Android profile can also take effect
from the app selection screen. Users need to see what is working, what will
change and how to recover across surfaces.

## What Changes

- Give Windows and Linux one desktop Ingress client with native lifecycle
  adapters. Support macOS on a best-effort basis without requiring native tests.
  Keep explicit listeners usable without privileged interception.
- Retain native Android Compose with compact navigation, adaptive detail panes,
  draft recovery and a single review of pending activation changes.
- Separate Ingress and Egress Console navigation and data requests. Surface
  stale evidence, authorize actions individually and add mobile layouts.
- Align status terms and recovery actions with the local CLI. Preserve FreeBSD
  and Linux headless operation and existing automation.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `ingress-control-plane` covers role-aware views, observation freshness,
  bounded disclosure and Android change review.
- `deployment` covers optional desktop ownership, accessible client navigation
  and headless compatibility.
- `platform-and-dns` covers verification of the affected Windows user and
  unsupported system proxy actions.

## Impact

Affects Android, Console assets, local control consumers, Windows proxy
integration, desktop packaging and test fixtures. Existing daemons remain
independently installable. No wire, routing policy or configuration format
change. iOS is outside scope.
