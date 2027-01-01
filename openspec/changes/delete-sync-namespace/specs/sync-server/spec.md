# Conditional Namespace retirement

## ADDED Requirements

### Requirement: Conditional Namespace retirement

The service SHALL require instance Root authority, the current inventory ETag and a request ID for deletion. A successful deletion SHALL immediately deny all access to that UUID, preserve a redacted replay record and prevent reuse on that instance. Frozen history SHALL remain protected.

#### Scenario: Deletion races a publication

- **WHEN** a publication commits after the reviewed inventory snapshot
- **THEN** deletion returns 412 and leaves the Namespace intact.

#### Scenario: Uncertain deletion result

- **WHEN** Root retries the accepted deletion with identical parameters after restart
- **THEN** the service returns 204 without repeating cleanup or disclosing deleted data.

#### Scenario: Frozen history

- **WHEN** Root requests deletion of a frozen Namespace
- **THEN** the service returns 409 and preserves protected inspection and export.

#### Scenario: Previously issued credentials

- **WHEN** a reader, invitation holder or staged importer tries to continue after deletion
- **THEN** the service denies access without changing another Namespace.
