# Desktop geodata download design

## Context

The editor stores a validated V2Fly file beside the managed configuration directory. Runtime matching uses immutable local inputs.

## Goals and non-goals

Support manual replacement from mirrors without introducing background refresh or subscription credentials.

## Decisions

Resolve each HTTPS destination and pin public addresses while retaining TLS hostname checks. Allow five redirects for GitHub release assets, one download at a time, a 90-second total timeout and the existing 64 MiB decoder limit. Stream the response and check the profile revision before fetching and before storing a fresh copy. Return only the relative file path.

## Risks and trade-offs

Mirrors can lag or serve different content. Users choose the source and review the draft. Successful decoding checks format and resource limits but cannot establish dataset trust. Direct connections bypass system proxy settings. Local import remains available.

## Migration plan

Existing local files remain usable. Removing the download action leaves stored profiles readable.
