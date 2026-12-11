# Repair implementation conformance

## Why

The capability audit identified differences in admission, configuration, proxying,
and management behavior. A response can also be lost after durable commit.

## What changes

Implement the existing contracts and define client recovery across the local
mutation commit boundary.

## Capabilities

### Modified capabilities

- `ingress-control-plane` defines mutation visibility and idempotent recovery.

## Impact

The role runtimes, policy loader, Transit importers, local management client,
and their regression suites are affected.
