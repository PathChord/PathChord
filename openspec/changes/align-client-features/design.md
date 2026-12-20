# Design

## Context

Android owns its VPN. Desktop uses a separate daemon and local control channel.

## Goals / Non-Goals

Share policy decisions and validators. Preserve host-specific ownership and avoid automatic elevation.

## Decisions

Measure successful payload I/O across routes. Only prefer already admitted candidates. Bind mutations to configuration generation. Keep private documents in local protected storage.

## Risks / Trade-offs

Counter resets invalidate samples. Route changes can interrupt connectivity. Test each platform separately.
