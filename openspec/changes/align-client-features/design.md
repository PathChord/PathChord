# Design

## Context

Android owns its VPN. Desktop uses a separate daemon and local control channel.

## Goals / Non-Goals

Share policy decisions and validators. Preserve host-specific ownership and avoid automatic elevation.

## Decisions

Measure successful payload I/O across routes. Only prefer already admitted candidates. Bind mutations to configuration generation. Keep private documents in local protected storage.

## Risks / Trade-offs

Counter resets invalidate samples. Route changes can interrupt connectivity. Test each platform separately.

## Explicit desktop capture

The adapter-only option leaves administrator routes untouched. A separate
session-only opt-in installs split default routes on a newly created dual-stack
PathChord interface. Existing, more specific routes keep their priority.
Conflicting split routes fail activation. The ephemeral adapter owns the new
routes so closing it removes only its routes, including after process loss.
Outer connections use selected physical sources. Linux also binds each
socket to its device. Windows uses the strong host model.

Windows requests UAC for a fixed-purpose packet bridge. The desktop daemon
continues to own private files, policy and the original control endpoint.
Only framed packets traverse the local one-instance pipe. Linux native packages
use the existing transient systemd capability unit.
