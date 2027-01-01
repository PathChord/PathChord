# Connect trusted consent to private credential storage

## Context

`projection::Policy` already distinguishes credential classes and disclosure policy. The role adapter in `control/credentials.rs` only checks whether an existing local slot resolves. The configuration-schema contract already defines explicit sharing, reference and skip behavior.

## Goals / Non-Goals

Implement the existing policy with real providers on eligible hosts, including an independently reviewed receiving side.

Out of scope are sharing device or administrator private keys, API Tokens, local management secrets, complete engine documents and adding a second YAML schema.

## Decisions

Keep decisions in device-private state keyed by Namespace, origin, transfer direction and credential class. Prompt with the existing disclosure warning before first use. Preserve the whole-Subscription gate and never synthesize a placeholder, deletion or partial Subscription. Retain reference or skip behavior for other resources.

Resolve only eligible fields through the owning provider. Reproject immediately before sending every draft, retry or publication. A changed consent, endpoint, authentication method or TLS policy holds affected work. Require fresh review and signatures for changed content. Previously disclosed values can persist in server history.

Stage accepted values into new opaque slots. Validate the complete candidate and provider origin rules before swapping bindings. Journal ownership so rollback only collects newly allocated unreferenced slots. Keep the previous slot until activation succeeds. Platforms without an eligible private provider must hold the resource with a diagnostic.

Keep secrets out of YAML generated for credential references, browser actions, diagnostics, audit records and receipts. A permitted sensitive payload can contain values in retained server history. Never label that history secret-free.

## Risks / Trade-offs

- Expired consent can race delivery. Check the captured consent generation immediately before transport and hold uncertain deliveries for receipt lookup.
- A provider failure could weaken authentication. Refuse incomplete bindings and preserve the active graph.

## Migration plan

Initialize existing installations with sharing off. Preserve local slots and old queues without granting upload permission. Disabling the feature stops future disclosure and leaves existing private bindings intact.
