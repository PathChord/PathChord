# Implementation and acceptance checks

## 1. Evidence and ownership

- [ ] 1.1 Define scoped observation fixtures for direct, ordinary Transit Proxy, mixed, idle, partially ready, stale and unknown states. Verify equivalent labels against CLI predicates.
- [ ] 1.2 Expose authenticated role and permitted resource discovery. Test denied grants, older endpoints, principal changes and redaction.
- [ ] 1.3 Bind Windows proxy checks and journal recovery to the affected owner. Verify mismatched owners cannot mutate settings with fake adapters.
- [ ] 1.4 Verify interactive and service accounts separately on Windows, including interruption, exact restoration and unsupported manual fallback.

## 2. Operator experience

- [ ] 2.1 Split Console loading by resource. Reproduce first-load failure, stale refresh, access loss, delayed responses and SSE EOF in Chromium with controlled responses.
- [ ] 2.2 Run both role daemons on loopback and confirm the Console issues only supported reads, preserves rule drafts and shows authorization cleanup.
- [ ] 2.3 Add scoped navigation, authentication panel, destructive action review, charts and mobile details. Verify keyboard operation, contrast, locales and both themes at 390 and 1280 CSS pixels.
- [ ] 2.4 Test CLI human recovery hints and unchanged JSON, YAML and exit status fixtures. Exercise Linux and FreeBSD headless startup separately.

## 3. Android

- [ ] 3.1 Implement five compact destinations, rail and adaptive detail panes. Test navigation, focus, landscape, large text and rotation with dirty drafts.
- [ ] 3.2 Add scope and target evidence to Overview. Exercise direct capture, mixed routing and total target loss without false remote success.
- [ ] 3.3 Review frozen changes before restart. Test A to B import from App scope, cancellation, stale consent, removed packages and rollback.
- [ ] 3.4 Run debug build, lint, unit and emulator tests. Record physical phone and tablet checks separately, including TalkBack and network transitions.

## 4. Shared desktop

- [ ] 4.1 Package an offline shell with typed local bridge. Verify renderer isolation, inaccessible endpoints, configuration validation and no implicit gateway.
- [ ] 4.2 Implement first launch, profile import, identity verification and subscriptions. Test denied access, rejected input and preservation of the active graph.
- [ ] 4.3 Implement Overview, Nodes, Routes, Traffic and Settings. Verify listener copy, diagnostics, rule conflicts, restart indications and per-user preferences.
- [ ] 4.4 Validate Windows installation, tray, sign-in, attach, quit, upgrade and uninstall with both owned and independent processes on a native host.
- [ ] 4.5 Validate Linux desktop entry, user socket, manual proxy instructions and close behavior with and without a tray on a native desktop.
- [ ] 4.6 Validate macOS app bundle, private socket, login preference, menu bar, reopen and quit on macOS.
- [ ] 4.7 Check screen readers, keyboard, scaling, both locales and dark mode on each desktop. Record host and package versions.

## 5. Integration and documentation

- [ ] 5.1 Run workspace formatting, locked Clippy, binary build and all-target tests. Confirm each daemon still builds independently.
- [ ] 5.2 Update bilingual guides and design, reconcile detailed contracts and Chinese counterparts during spec sync, and separate local, native and deployed evidence in implementation status.
- [ ] 5.3 Verify Markdown lint, document contracts, examples, links, anchors, strict OpenSpec validation and whitespace before archive.
