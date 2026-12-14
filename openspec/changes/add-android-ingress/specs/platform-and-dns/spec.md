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

Android SHALL default to system network selection and recover on default-network changes. It SHALL offer optional cellular standby and concurrent Wi-Fi and cellular operation independently of Transit selection. Additional cellular use SHALL require opt-in. Metered restrictions SHALL exclude disallowed networks before dialing and retire ineligible Paths on change. Each Path SHALL retain independent authentication and obey existing Path ceilings, Session closure rules and retry limits.

#### Scenario: Default network changes

- **WHEN** the selected network disappears and another eligible network becomes available
- **THEN** new attempts use the eligible network and a closed Session is replaced only under existing reconnect rules with a fresh SessionID.

#### Scenario: Concurrent networks lose Wi-Fi

- **WHEN** concurrent mode has authenticated Paths on both networks and Wi-Fi disappears
- **THEN** the surviving eligible cellular Path continues the live Session without reassigning the lost socket.

#### Scenario: Cellular standby is restricted

- **WHEN** Wi-Fi fails and the only cellular network is prohibited by the metered preference
- **THEN** Ingress reports no eligible network and sends no probes or payload on that network.
