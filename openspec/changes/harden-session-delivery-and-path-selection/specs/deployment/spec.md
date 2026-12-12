# Spec delta

## ADDED Requirements

### Requirement: TLS identity provisioning

Key generation SHALL create a private PATHCHORD-IDENTITY-V2 file containing an ML-DSA-65 certificate and matching PKCS#8 key, and publish only its public-key fingerprint. Daemons SHALL reject other identity formats.

#### Scenario: Initialization creates a missing identity

- **WHEN** `config init` generates a missing role identity
- **THEN** that role's result includes its fingerprint in `public_key` and omits the field when reusing an existing file

#### Scenario: A service receives an obsolete identity

- **WHEN** the configured identity lacks the required v2 tag
- **THEN** startup fails without generating or trusting a replacement
