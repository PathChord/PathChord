# Add device routing and Ingress web rule editing

## Why

VPN application lists control capture. A captured application still needs to choose its final exit independently for different destinations.
Standalone operators also need to inspect and maintain portable rules from the existing Console.

## What Changes

Add ordered device-local overrides per Android profile, owner and DNS evidence for TUN flows, optional private GeoIP and GeoSite imports, and a bilingual editor with bounded hit diagnostics. Keep the existing Egress Transit binding and automatic Path pool.
Add authenticated visual and YAML views and opt-in editing for persisted standalone Ingress rules.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `configuration` defines ordered device overrides and failure behavior.
- `configuration-schema` defines the opt-in Web Gateway write switch.
- `platform-and-dns` defines Android attribution and DNS hints.
- `ingress-control-plane` defines rule editing and hit diagnostics.

## Impact

Android, JNI, Ingress and the shared policy evaluator gain opt-in routing. Portable YAML, the wire protocol, standalone routing and Egress remain compatible.
