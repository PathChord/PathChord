# Android platform delta

## ADDED Requirements

### Requirement: Android VPN admission and DNS

Android SHALL admit exactly one system-provided TUN listener per active VPN and reject other listener types or multiple TUN listeners before activation. It SHALL apply validated addresses, MTU, IPv4 and IPv6 routes and DNS settings, process TCP and UDP through bounded TUN flows, and apply existing DNS policy to captured DNS. It SHALL support all apps, an allowlist or a denylist as mutually exclusive capture modes.

#### Scenario: Invalid capture scope

- **WHEN** both lists are supplied, a selected package cannot be resolved or an allowlist is empty
- **THEN** activation fails without widening capture to all applications.

#### Scenario: Dual-stack application traffic

- **WHEN** included and excluded applications send IPv4 and IPv6 TCP, UDP and DNS traffic
- **THEN** only included traffic enters Ingress and blocked DNS receives the configured policy result without a fallback lookup.

### Requirement: Protected Android outbound traffic

Ingress SHALL prevent VPN recapture of every outbound connection and datagram, including direct forwarding, Path and Transit transports, bootstrap and upstream DNS, probes, subscriptions and retries. It SHALL require successful VPN exclusion and any required network binding before first use. Failure SHALL abort the affected attempt without an unprotected retry or implicit direct fallback.

#### Scenario: Protection fails on a retry

- **WHEN** socket protection fails on a replacement transport
- **THEN** the socket is closed before any connection or datagram and a redacted failure is observable.

### Requirement: Physical network selection for Android Paths

Android SHALL default to system selection and offer cold standby, hot standby and aggregation independently of Transit selection. It SHALL preserve the VPN and TUN reactor on physical handoff, bind new sockets and DNS to eligible networks before use and retire stale bindings. It SHALL NOT reassign a live socket or restart the entire Ingress solely because the default network changed.

#### Scenario: System default moves to cellular

- **WHEN** Android chooses cellular as its default and policy permits it
- **THEN** new traffic may use cellular without a second network request and the client reports that usage.

#### Scenario: Cold standby loses Wi-Fi

- **WHEN** Wi-Fi was usable and then disappears
- **THEN** no cellular traffic was initiated by the client while Wi-Fi was eligible and only then may an opted-in, permitted cellular fallback be requested.

#### Scenario: No ready Path survives

- **WHEN** the final Path fails before a replacement is ready
- **THEN** only a separately negotiated and eligible suspension permits same-Session recovery, otherwise the Session closes and any replacement has a fresh SessionID.

#### Scenario: Concurrent networks lose Wi-Fi

- **WHEN** an aggregated Session has a surviving permitted cellular Path
- **THEN** it can carry existing work while the lost Path is retired and Wi-Fi recovery uses a fresh socket.

#### Scenario: Wi-Fi returns during standby failover

- **WHEN** the preferred network is stable and its replacement Path is ready
- **THEN** both directions return to Wi-Fi, the temporary cellular data Path retires and only hot standby may retain a restricted reserve.

#### Scenario: An outdated callback races a prohibited network

- **WHEN** roaming becomes forbidden or the network disappears during resolution or binding
- **THEN** Ingress discards stale results, closes affected sockets and issues no new traffic on that network, including background probes and DNS.
