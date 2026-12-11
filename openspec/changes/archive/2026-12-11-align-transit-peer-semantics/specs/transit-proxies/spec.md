# Transit peer compatibility

## ADDED Requirements

### Requirement: Preserve accepted source semantics

Transit SHALL preserve source-specific transport selection, capability defaults,
timing units, TLS identity and authentication when preparing imported nodes.

#### Scenario: A supported Clash node omits UDP

- **WHEN** a Clash SOCKS5, Shadowsocks, VMess, VLESS, Trojan or AnyTLS node omits `udp`
- **THEN** its adapter does not advertise ordinary UDP

#### Scenario: A Clash node selects a transport-specific default

- **WHEN** a Clash TUIC node omits ALPN, a Clash gRPC node omits its service name, or a Clash VLESS or VMess WSS node specifies a Host without a TLS server name
- **THEN** the client respectively offers h3, calls GunService, or verifies TLS with the WebSocket Host

#### Scenario: A Clash node selects an HTTP carrier

- **WHEN** a supported Clash VLESS or VMess node selects HTTP or h2
- **THEN** the carrier follows the selected HTTP version independently of TLS and the HTTP/1 client sends its first payload before waiting for the response

#### Scenario: An old normalization is restored from cache

- **WHEN** the cache predates these source-specific defaults
- **THEN** admission requires a successful refresh from the configured source

### Requirement: Match native client wire defaults

Supported adapters SHALL preserve their reference client defaults for packet
identifiers, authenticated handshake metadata, length masking and padding rules.

#### Scenario: A peer supplies a multi-part AnyTLS padding rule

- **WHEN** the selected rule contains several target lengths and check markers
- **THEN** the client executes them in order against the remaining bytes

#### Scenario: An SS2022 client sends its first datagram

- **WHEN** an authenticated UDP association sends its first packet
- **THEN** it uses packet identifier zero and subsequent sends advance monotonically

#### Scenario: VMess and VLESS use reference client identities

- **WHEN** a nonempty user ID cannot be parsed as a UUID
- **THEN** VMess and VLESS use UUIDv5 over its original UTF-8 bytes in the nil namespace

#### Scenario: An AEAD VMess or REALITY handshake uses default options

- **WHEN** VMess selects an AEAD body or a client creates a REALITY proof
- **THEN** VMess enables chunk-length masking by default and the REALITY proof advertises client version 1.8.2

### Requirement: Share authenticated QUIC connections

Each Hysteria2 or TUIC adapter SHALL reuse a healthy authenticated connection
across independent TCP streams and UDP associations, retaining at most one idle
connection for up to 60 seconds.

#### Scenario: Consecutive requests reach the same node

- **WHEN** a new flow begins while the adapter has a healthy reusable connection
- **THEN** it uses that connection and isolates each flow's data and closure

#### Scenario: The last flow closes

- **WHEN** no flow remains and the idle deadline expires
- **THEN** the adapter releases the connection and its heartbeat and receive tasks
