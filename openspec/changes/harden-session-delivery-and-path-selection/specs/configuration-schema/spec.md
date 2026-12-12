# Spec delta

## ADDED Requirements

### Requirement: Explicit TLS peer fingerprints

Egress publicKey and nextPublicKey SHALL contain unpadded base64url SHA-256 fingerprints of the raw ML-DSA-65 public key.

#### Scenario: A second pin is staged

- **WHEN** both distinct pins are configured
- **THEN** only a peer proving possession of one of the corresponding private keys can authenticate
