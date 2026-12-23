# Distribution identity

## ADDED Requirements

### Requirement: Channel-specific package versions

Published desktop and server builds SHALL share one canonical version and
source commit across downloads, CLI version output, GUI About, release titles
and corresponding container metadata. Native versions SHALL preserve upgrade
ordering from the previous stable release through successive nightlies to the
target stable release.

#### Scenario: Rolling build

- **WHEN** an untagged nightly is built for an upcoming stable version
- **THEN** its version is `<target>-nightly.<YYYYMMDD>.<sequence>` using UTC and an increasing numeric sequence, and its full diagnostic version appends `+<short-sha>`.

#### Scenario: Tagged release

- **WHEN** a release tag is selected
- **THEN** the version matches the tag without its optional leading `v` and publication fails on disagreement with the tagged source version.

#### Scenario: Repeated builds

- **WHEN** two distinct nightly runs build the same revision on one UTC day
- **THEN** the later run has a higher version and both identify that revision.

### Requirement: Download selection by installation method

Workflow summaries SHALL group available user downloads under Setup, Portable
and Native packages with checksums. Intermediate artifacts SHALL use an
`internal-` prefix and stay out of public assets and download groups.

#### Scenario: Windows setup selection

- **WHEN** a user selects a Windows role installer
- **THEN** the direct download is `pathchord-<version>-windows-<arch>-<role>-setup.exe` and its bytes match SHA256SUMS.

#### Scenario: Portable selection

- **WHEN** a user selects a portable download
- **THEN** its basename is `pathchord-<version>-<os>-<arch>-portable` with extension `.zip` on Windows and `.tar.gz` elsewhere and its bytes match SHA256SUMS.

#### Scenario: Native and aggregate downloads

- **WHEN** a workflow offers native Unix packages and the complete package set
- **THEN** Unix packages retain platform conventions and the aggregate artifact is named `pathchord-<version>-all-packages`.
