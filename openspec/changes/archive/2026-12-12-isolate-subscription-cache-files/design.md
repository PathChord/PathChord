# Cache ownership checks

## Context

The policy validator sees declarations. Ingress also has persistent management overrides and knows the cache root at runtime.

## Decisions

Compare path components without requiring files to exist. Validate the combined inventory before committing management changes. At publication, check the compacted snapshot's owner as well as the existing journal owner. Reject an alias to a live source before replacing the snapshot.

## Trade-offs

Lexical checks cannot resolve every filesystem alias. The publication check covers aliases to existing snapshots while allowing a file from a removed source to be reused.
