# Recover management access without choosing a cache owner

## Context

The control database stores the original source configuration and a per-publication receipt. Ordering the subscriptions cannot establish which one should own a shared file.

## Decision

Derive conflicts when opening the control store and when the inventory changes. Keep the original settings visible but omit the cache from the effective worker config for every claimant. Reject new conflicts. Advance the surviving source epoch when a deletion restores unique ownership so in-flight refreshes cannot publish under obsolete cache settings.

## Trade-offs

Affected subscriptions need a successful online refresh for new data while caching is suspended. No existing file is moved, removed or assigned by guesswork.
