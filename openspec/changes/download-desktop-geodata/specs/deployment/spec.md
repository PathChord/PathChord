# Desktop geodata imports

## ADDED Requirements

### Requirement: Desktop geodata imports

The desktop SHALL offer explicit local and public HTTPS imports for GeoSite and GeoIP, including GitHub and CDN choices. It MUST validate the selected V2Fly format before staging a private local copy and MUST keep the URL out of the configuration. Downloading MUST NOT apply a profile.

#### Scenario: User downloads a database

- **WHEN** the user requests a valid database for the current profile revision
- **THEN** the draft references a local copy for review and the saved profile remains unchanged

#### Scenario: Import fails

- **WHEN** a destination or redirect is unsafe, the download exceeds 64 MiB or 90 seconds, the selected decoder fails, or the profile revision changes
- **THEN** the operation fails without replacing the previous database reference or exposing the URL in errors
