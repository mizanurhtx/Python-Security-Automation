# Changelog

All notable changes to this project are documented here. Format follows Keep a Changelog.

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
