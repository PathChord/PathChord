# Simplify desktop MCP authentication

## Why

Desktop users need local status access without a credential exchange and
remote access without operating an authorization server.

## What changes

- **BREAKING** Remove OAuth discovery, issuer settings and introspection.
- Accept read-only requests without a key on desktop loopback HTTPS.
- Use revocable pre-shared keys for privileged and network clients.

## Capabilities

### Modified capabilities

- `ingress-control-plane` defines authentication and authorization.
- `deployment` describes desktop settings and listener safety.

## Impact

Desktop HTTPS clients using OAuth must obtain a key. The standalone service
keeps its private grant files. Local stdio and role daemons are unchanged.
