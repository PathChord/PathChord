# Resource-based startup

## MODIFIED Requirements

### Requirement: Private credentials and protected service lifecycle

Listener and node secrets SHALL be private JSON documents in `IngressService.spec.credentialsDir`, named by opaque `credentialsRef` values, and SHALL NOT be committed. Local control SHALL use Unix ownership/permissions or Windows Named Pipe ACLs. The opt-in Web Gateway SHALL share the [control service](../../../../../specs/ingress-control-plane/spec.md) authentication and capability boundary. Services SHALL own task/connection cleanup and report restart-required startup-only changes during reload.

#### Scenario: Required listener credentials meet SOCKS4

- **WHEN** a listener requires a Basic or SOCKS5 credential document containing `username` and `password`, and a client attempts SOCKS4 or SOCKS4a
- **THEN** the listener refuses the connection rather than bypassing required credentials.

#### Scenario: Prometheus retains management authorization

- **WHEN** `/metrics` is requested through the explicitly enabled Web Gateway
- **THEN** the request uses the same bearer authentication, Origin checks, and `metrics:read` capability as management metric queries; a configured `spec.web.tokenFile` supplies the bearer token.

#### Scenario: Service shutdown

- **WHEN** a service receives Ctrl-C or, on Unix, SIGTERM
- **THEN** it shuts down its owned tasks and connections.

#### Scenario: Startup-only configuration change

- **WHEN** reload reports that an identity, listener topology, or other startup-only change requires a restart
- **THEN** a service restart is required to apply that change; persistent configuration changes otherwise follow the reload contract.
