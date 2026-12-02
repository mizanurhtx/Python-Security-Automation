# Changelog

All notable changes to this project are documented here. Format follows Keep a Changelog.

## [1.0.1] - 2026-12-01 (CI run recorded by GitHub as 2026-12-02 00:03 UTC)

### Fixed

- File-integrity baseline: re-running `baseline --out <same path>` no longer fails with a `PermissionError` for the file owner (the baseline file is read-only after the first run, so it is made writable before being overwritten). Also, the baseline file and its digest are now excluded from the scan when they live inside the directory being baselined, and from `check` comparisons, so they no longer show up as added or modified files.
- Removed dead code in the IOC extractor (a domain-vs-URL guard that could never trigger).
- Ran `ruff format` — 8 files were unformatted; `ruff format --check` now passes.

### Changed

- Test suite grew from 53 to 56 tests (3 new tests cover the baseline fixes above).
- README and TESTING.md now state that GitHub Actions CI has executed and passes (latest run 2026-12-01, 18:03 CST — GitHub recorded 2026-12-02 00:03 UTC, success), replacing the stale "not yet executed on GitHub" notes.
- SECURITY.md now states that secret scanning, push protection, and Dependabot alerts are enabled, instead of saying they "should be enabled".

## [1.0.0] - 2026-12-01

### Added

- File Hash Calculator (`file_hash`): SHA-256 for files and directories, 64 KiB chunked reads, JSON output.
- IOC Extractor (`ioc_extractor`): IPv4, domain, URL, MD5/SHA-1/SHA-256 extraction with validation, defang handling, JSON and CSV export.
- Log Analyzer (`log_analyzer`): JSONL auth-log parsing, sliding-window brute-force detection, unusual-activity findings.
- IP Reputation Enrichment (`ip_reputation`): local classification via `ipaddress`; optional external provider hook that refuses non-public IPs.
- Security Report Generator (`report_generator`): findings to JSON, CSV, and Markdown with confirmed vs potential status.
- File Integrity Monitoring (`file_integrity`): baseline creation, comparison (added/modified/deleted), SHA-256 tamper check on the baseline.
- pytest suite: 53 tests covering unit, edge-case, invalid-input, and error-handling scenarios.
- Documentation: README, usage guide, log format, troubleshooting, testing report, sources.
- CI workflow: GitHub Actions (pytest + Ruff + Bandit).
