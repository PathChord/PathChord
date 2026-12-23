# Design

## Context

The release caller delegates packaging to nightly.yml. The checkout version
can be overridden by a repository variable, while pathchordctl reads Cargo
metadata. The release caller also matches macOS filenames explicitly.

## Goals / Non-Goals

Make builds identifiable after extraction and preserve upgrade order.
Keep existing role payloads, publication triggers, Android builds and
container promotion permissions unchanged.

## Decisions

- Resolve the event or explicit tag against the pinned checkout once.
  Validate SemVer and reject conflicting overrides. Keep standalone local
  packaging overrides. Advance the development manifest to the planned next
  stable version after release. Reject nightly targets at or below the latest
  stable tag. Never infer the next minor or patch from the wall clock.
- Use the original run creation date and monotonically increasing run ID
  across callers. Retries reuse the identity and replace only that run's
  artifacts. Pass version and commit through job outputs. Embed the full
  version in CLI and GUI builds with a local manifest fallback. Keep SHA
  metadata out of filenames because SemVer ignores it for precedence.
- Use Debian and RPM tilde prereleases, Alpine and FreeBSD pre-release
  suffixes and Arch prerelease ordering verified by native comparators.
  Keep the Windows display string separate from bounded numeric file fields.
  Reject overflow and compare canonical versions for installer upgrades.
- Assemble public files once, then hash and upload individual files without
  wrapping. Consume the same inventory for summaries, the aggregate and
  release uploads. Keep the rolling nightly tag and existing asset eligibility.
  Pass version and revision to container jobs, retaining edge and stable
  aliases and using a registry-safe version tag.

## Risks / Trade-offs

Filename consumers must migrate together. Restrict assembly to current
internal inputs to avoid stale files on retries. Gate rolling publication
against older runs replacing newer builds. Check native ordering with real
package tools because punctuation has different semantics across formats.

## Migration Plan

Test both callers in verification mode before publication. Update guide
examples and checksum consumers with the workflow switch. Preserve historical
release assets. On failure stop promotion and restore the previous rolling
assets and tag together.
