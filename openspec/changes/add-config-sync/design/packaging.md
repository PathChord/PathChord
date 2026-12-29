# Sync Server packaging and releases

## Independent release boundaries

Keep `pathchord-sync` in the PathChord repository as an independent TypeScript component. Its semantic version, the synchronization API major and the Rust client version advance independently. Publish releases from `sync-vX.Y.Z` tags. Build the shared Hono application and Web assets once per release input, then assemble host-specific artifacts. The existing Cargo role builds and CLI require no Node.js or Workers dependencies. Operate no official public Sync Server.

| Target | Deployment inputs | Persistent state |
| --- | --- | --- |
| Docker | Non-root Node.js image, Compose example, HTTPS termination, instance secrets | SQLite on a mounted volume |
| Cloudflare Workers | Worker bundle, shared Web assets, Wrangler configuration template, one-click deployment entry | Bound D1 database and Worker secrets |

Keep bootstrap secrets out of public templates and generated assets. The one-click path provisions or requests operator-owned bindings and runs the same migrations as the downloadable bundle. Do not silently replace an existing binding or reissue administrator credentials during redeployment. Templates distinguish initial provisioning from subsequent upgrades.

## Workflows

- **CI** checks affected TypeScript, Web, shared contracts, migrations and packaging inputs. Validate OpenAPI against shared request fixtures, including restricted reads, competing writes, replay, quota and error handling on both adapters.
- **Nightly** builds independent service previews from a recorded commit. Publish the preview image under `nightly` with traceable build metadata. Keep stable tags unchanged.
- **Release** checks the service tag against its own version and publishes a GHCR multi-platform manifest for `linux/amd64` and `linux/arm64`. Publish exact version, compatible minor and stable `latest` tags for stable releases. Attach the Compose example, Worker deployable package, Wrangler template, D1 migrations and OpenAPI description. Expose the one-click Workers deployment entry.

Check that a real Docker recreation preserves its volume and a deployed Worker retains its D1 state across updates. Separate local emulation, architecture builds, native runs and deployed evidence. Exercise a migration in each direction with the portable backup format. Record source and target schema versions, verification results and gaps.

## Upgrades and recovery

Version migrations for both adapters. Check compatibility before accepting writes, preserve a consistent backup before destructive schema changes and test interrupted upgrades. Roll back application and compatible storage together when required. Do not restart publication from an older snapshot until recovery checks reconcile trusted history. The client must explicitly confirm any server change. See [recovery](recovery.md) for cross-host restoration.
