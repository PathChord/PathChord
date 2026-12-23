# Tasks

## 1. Build versions

- [x] 1.1 Add a shared resolver to both callers and extend scripts/check-package-versions.py with tagged, manual, scheduled, conflicting override, stale target, same-day and retry fixtures. Verify expected order and rejection cases.
- [x] 1.2 Propagate the resolved identity into pathchordctl and GUI About. Assert matching version and revision in packaged builds and manifest fallback locally.
- [ ] 1.3 Map versions in each native recipe and Windows installer. Test previous stable, two successive nightlies and target stable with native comparators and Windows upgrade tests including numeric limits.
- [x] 1.4 Pass version and revision to container builds. Inspect local labels and tag plans for both channels and verify promotion guards remain intact.

## 2. Downloads

- [x] 2.1 Update portable-packages.py and Windows packaging. Assert filenames and unchanged payloads for every supported target and role.
- [x] 2.2 Rename internal producers and consumers, generate grouped links and upload direct files plus the aggregate. Verify checksums, retry isolation and exclusion of internal files with an assembly fixture.
- [x] 2.3 Update release selectors including macOS and rolling titles. Test both upload inventories and stale run rejection without publishing.
- [x] 2.4 Update paired download guides with version and installation examples. Check links, anchors, language switches, lint, doc contracts, examples, strict OpenSpec validation and whitespace.

## 3. Integration

- [x] 3.1 Run workspace formatting, locked Clippy, binary builds and all-target tests. Record local results in the status snapshot.
- [ ] 3.2 Exercise tagged and nightly verification on GitHub Actions. Check summary links, downloaded hashes and absence of publication. Record hosted and native evidence separately from local results.
