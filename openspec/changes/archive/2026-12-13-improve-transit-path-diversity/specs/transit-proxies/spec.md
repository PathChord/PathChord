# REALITY handshake recovery delta

## ADDED Requirements

### Requirement: Bounded Chrome REALITY handshake pacing

Chrome REALITY SHALL initially use the classic profile without added delay.
Only after verifying a trusted decoy SHALL the adapter wait 50 ms between
TCP connect and ClientHello for its alternate and subsequent connections
within the original deadline. It SHALL preserve the single alternate
attempt, retry gate, backoff and profile preference. Decoys SHALL receive
no VLESS data.

#### Scenario: A trusted decoy precedes successful recovery

- **WHEN** the first Chrome handshake verifies a trusted decoy and an alternate attempt is permitted
- **THEN** the adapter opens a fresh connection and waits before the alternate ClientHello, allowing proxy data only after successful REALITY authentication

#### Scenario: An untrusted peer fails verification

- **WHEN** a peer fails both REALITY authentication and trusted decoy verification
- **THEN** the adapter rejects the connection without an alternate attempt or proxy data

#### Scenario: The deadline expires during the pause

- **WHEN** the remaining connection budget expires before the alternate ClientHello
- **THEN** the attempt fails within the original deadline without sending a ClientHello on that connection
