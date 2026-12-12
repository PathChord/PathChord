# Tasks

## 1. Terminal output, help and recovery

- [ ] 1.1 Add process fixtures for both roles. Reproduce hidden termination reasons and reload failures and assert the expected human output.
- [ ] 1.2 Implement status, describe, diagnostic and enrollment views. Check idle, degraded, stale, redacted, empty and truncated results, Unicode, control characters and narrow terminals.
- [ ] 1.3 Group help by purpose, document every option, alias and default and add offline version and examples. Snapshot help and parse every example.
- [ ] 1.4 Add actionable endpoint, permission, timeout, source, field, missing-resource and generation errors. Assert stderr hygiene and unchanged JSON and YAML envelopes on success and typed failure.

## 2. Selectors, targeting, export and completion

- [ ] 2.1 Share selector parsing across get, describe and config get. Test singular, plural, mixed case, exact names, both selector forms, malformed input and legacy enrollment aliases.
- [ ] 2.2 List authored kinds with provenance. Verify namespace defaults, -n, -A, conflicts, empty lists and EgressService isolation on temporary sources.
- [ ] 2.3 Add global role selection and both daemon socket spellings. Exercise discovery, explicit socket overrides, config init, role conflicts, lost replies and destructive confirmation with two isolated endpoints.
- [ ] 2.4 Separate export file and format parsing. Verify legacy filenames including json, both flag positions, machine success output, bounded snapshots and refusal to overwrite.
- [ ] 2.5 Generate Bash, Zsh, Fish and PowerShell completion offline. Verify command and option coverage, shell syntax where available and absence of service or credential access.

## 3. Health checks and automation

- [ ] 3.1 Map both status snapshots to typed properties, supplying missing local readiness evidence. Test stopped, idle, connected, degraded, stale and older daemon responses independently of admission.
- [ ] 3.2 Implement is-active, is-ready, is-connected, --quiet and show. Assert exit codes 0 through 3, property names, bare values, unknown fields and stdout separation.
- [ ] 3.3 Implement wait with a monotonic deadline. Use controlled time to test immediate success, transition, timeout during discovery or read, interruption and absence of further probes.

## 4. Runtime resources

- [ ] 4.1 Reconcile the local operation registry with existing dispatch. Test the five list and detail pairs, per-operation capability denial before lookup, invalid fields, missing IDs and older daemon rejection.
- [ ] 4.2 Add snapshot-backed detail lookup. Verify repeated child IDs across Sessions, resources beyond page one, equal sort keys, filter validation, page bounds, freshness and credential redaction.
- [ ] 4.3 Connect get and describe for Sessions, Paths, Streams, listeners and subscriptions. Exercise reusable scoped identities, page size and token handling, missing measurements and Egress rejection in process tests.

## 5. Observation, discovery and declarative editing

- [ ] 5.1 Implement wide, name and headerless tables. Check reusable names, namespace context, units, stable columns and rejected format combinations.
- [ ] 5.2 Implement watch for status and runtime get. Test initial output, bounded serial refresh, invalidated pages, restart, cancellation, closed pipes and structured-mode rejection.
- [ ] 5.3 Generate api-resources and explain from command and schema metadata. Check field paths, aliases, defaults, invalid alternatives and offline operation against supported validators.
- [ ] 5.4 Build one candidate for diff, apply and dry-run from files or stdin. Test multi-document replacement, omitted resources, redacted changes, diff exit codes and byte-identical repeat application.
- [ ] 5.5 Publish through the existing managed transaction. Inject duplicate identities, invalid references, adoption conflicts, single-file sources, concurrent edits and write failures. Verify atomicity, Egress isolation and activation reporting.
- [ ] 5.6 Update paired guides and affected designs, reconcile detailed registries and both language versions of the main specs at sync. Check examples, headings, links, anchors, paired identities, Markdown lint, strict OpenSpec validation and whitespace.
- [ ] 5.7 Run workspace formatting, locked all-target Clippy with warnings denied, locked binary builds and locked all-target tests. Record local fixtures, native platform checks and any deployed evidence separately in implementation status.
