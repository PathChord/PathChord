# Desktop MCP authentication design

## Decisions

Use the bound listener and accepted socket peer to establish loopback access.
Do not trust a Host or forwarding header to establish locality. Give keyless
desktop clients a dedicated audit identity and only the status scope. A
supplied credential must validate even on loopback. Keep TLS and reject
browser origins. Recheck access under the host lock after reading the body.

Reuse the existing random per-client Bearer format and verifier storage.
Desktop keys last until revoked, rotated or the listener stops. Service grants
keep their one-hour maximum. Remove the outbound identity provider client.

## Risks

Any process with loopback connectivity can request status. Prefer private
stdio on shared hosts and never forward the keyless listener. Longer-lived
keys require deliberate rotation. Clients migrating from OAuth must switch
to a desktop-issued key before reconnecting remotely.
