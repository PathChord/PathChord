# Spec delta

## ADDED Requirements

### Requirement: Uniform adapter preparation deadline

Static and imported Transit adapter preparation SHALL include construction and readiness in the same bounded deadline.

#### Scenario: Static preparation exceeds its budget

- **WHEN** a static adapter cannot finish construction within its preparation deadline
- **THEN** the candidate fails without replacing a working configuration
