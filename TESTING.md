# Testing Report — Python Security Automation

Verification date: **2026-12-01**, re-verified **2026-12-01** after the fixes listed in CHANGELOG [1.0.1]. Environment: Linux, Python **3.12.3**, pytest 9.2.0, Ruff 0.17.6, Bandit 1.9.4. All results below are real output from commands run in this environment; nothing is invented.

## Test classification

| Feature | Status |
|---|---|
| file_hash (single file, directory scan, chunked reads, error handling) | Implemented and tested |
| ioc_extractor (IPv4/domain/URL/hash, validation, defang, CSV/JSON) | Implemented and tested |
| log_analyzer (JSONL parsing, brute-force, unusual auth) | Implemented and tested |
| ip_reputation (classification, private-IP refusal) | Implemented and tested |
| report_generator (JSON/CSV/Markdown, confirmed vs potential) | Implemented and tested |
| file_integrity (baseline, compare, tamper check) | Implemented and tested |
| GitHub Actions CI workflow | Implemented and tested — executed on GitHub 2026-12-01 (CST; GitHub recorded 2026-12-02 00:03 UTC), latest run: success |

## pytest — 56 passed, 0 failed

Command: `.venv/bin/python -m pytest -v` (from the repository root)

```text
tests/test_file_hash.py::test_hash_file_matches_hashlib PASSED
tests/test_file_hash.py::test_hash_file_empty PASSED
tests/test_file_hash.py::test_hash_file_large_chunked PASSED
tests/test_file_hash.py::test_hash_file_missing_raises PASSED
tests/test_file_hash.py::test_hash_file_directory_raises PASSED
tests/test_file_hash.py::test_scan_directory_recursive PASSED
tests/test_file_hash.py::test_scan_directory_non_recursive PASSED
tests/test_file_hash.py::test_scan_directory_missing_raises PASSED
tests/test_file_hash.py::test_baseline_round_trip PASSED
tests/test_file_hash.py::test_compare_no_changes PASSED
tests/test_file_hash.py::test_compare_detects_added_modified_deleted PASSED
tests/test_file_hash.py::test_tampered_baseline_rejected PASSED
tests/test_file_hash.py::test_load_baseline_missing_raises PASSED
tests/test_file_hash.py::test_cli_hash_file PASSED
tests/test_file_hash.py::test_baseline_can_be_recreated_over_same_path PASSED
tests/test_file_hash.py::test_baseline_file_excluded_when_inside_scanned_dir PASSED
tests/test_file_hash.py::test_compare_ignores_baseline_files_in_scanned_dir PASSED
tests/test_file_hash.py::test_cli_missing_file_returns_1 PASSED
tests/test_ioc_extractor.py::test_valid_ipv4_accepted PASSED
tests/test_ioc_extractor.py::test_invalid_ipv4_rejected PASSED
tests/test_ioc_extractor.py::test_domain_validation PASSED
tests/test_ioc_extractor.py::test_extract_ipv4_and_reject_invalid PASSED
tests/test_ioc_extractor.py::test_extract_domain_not_bare_word PASSED
tests/test_ioc_extractor.py::test_extract_url PASSED
tests/test_ioc_extractor.py::test_extract_hashes PASSED
tests/test_ioc_extractor.py::test_defanged_indicators PASSED
tests/test_ioc_extractor.py::test_duplicates_deduplicated PASSED
tests/test_ioc_extractor.py::test_refang PASSED
tests/test_ioc_extractor.py::test_extract_from_file PASSED
tests/test_ioc_extractor.py::test_extract_from_missing_file PASSED
tests/test_tools.py::test_parse_timestamp_valid PASSED
tests/test_tools.py::test_parse_timestamp_invalid_returns_none PASSED
tests/test_tools.py::test_parse_log_file_counts PASSED
tests/test_tools.py::test_brute_force_detected PASSED
tests/test_tools.py::test_brute_force_below_threshold PASSED
tests/test_tools.py::test_brute_force_invalid_threshold PASSED
tests/test_tools.py::test_unusual_auth_success_after_failures PASSED
tests/test_tools.py::test_analyze_summary PASSED
tests/test_tools.py::test_analyze_missing_file PASSED
tests/test_tools.py::test_classify_public PASSED
tests/test_tools.py::test_classify_private PASSED
tests/test_tools.py::test_classify_loopback_and_link_local PASSED
tests/test_tools.py::test_classify_invalid PASSED
tests/test_tools.py::test_enrich_local_never_network PASSED
tests/test_tools.py::test_external_enrichment_refuses_private_ip PASSED
tests/test_tools.py::test_external_enrichment_public_ok PASSED
tests/test_tools.py::test_external_enrichment_provider_failure_handled PASSED
tests/test_tools.py::test_cli_ip_reputation PASSED
tests/test_tools.py::test_validate_finding_defaults PASSED
tests/test_tools.py::test_validate_finding_bad_severity PASSED
tests/test_tools.py::test_validate_finding_missing_title PASSED
tests/test_tools.py::test_build_report_counts PASSED
tests/test_tools.py::test_markdown_distinguishes_confirmed_vs_potential PASSED
tests/test_tools.py::test_load_findings_round_trip PASSED
tests/test_tools.py::test_load_findings_bad_json PASSED
tests/test_tools.py::test_cli_report_generator PASSED

============================== 56 passed in 0.10s ==============================
```

## Compile check

Command: `.venv/bin/python -m py_compile src/security_tools/*.py` — exit 0, no output (all six modules compile).

## Ruff

Command: `.venv/bin/ruff check src tests` — **All checks passed!**
Command: `.venv/bin/ruff format --check src tests` — **10 files already formatted** (re-verified 2026-12-02; an earlier run found 8 files unformatted and they were reformatted with `ruff format`, tests re-run after).
(An initial run found 24 findings — unused imports and lines over 88 characters. All were fixed in the source; the remaining E501 findings in test fixture strings are covered by a documented per-file ignore in `pyproject.toml`.)

## Bandit

Command: `.venv/bin/bandit -r src -ll`

```text
Total issues (by severity):
    Undefined: 0
    Low: 0
    Medium: 0
    High: 0
```

## Manual CLI verification (sample data)

All six tools were run against `samples/` and produced the outputs documented in `docs/usage.md`:

- `file_hash`: `d9873283bf0605aeef47779450f7ac6f4ef7e4b6ddcb7f03d00ea713aca31d80` for `samples/sample-files/readme.txt`
- `ioc_extractor`: 9 indicators found; `999.999.999.999` and bare words rejected
- `log_analyzer`: 10 events, 4 findings (2 brute-force, 1 success-after-failures, 1 off-hours)
- `ip_reputation`: public / private / invalid classified correctly
- `report_generator`: 2 findings — 1 confirmed, 1 potential
- `file_integrity`: baseline of 3 files; clean check reported 0 added / 0 modified / 0 deleted / 3 unchanged

## Not tested

- Windows PowerShell execution: commands are documented but were not run on Windows in this environment (Linux only). The code uses `pathlib` and has no POSIX-only calls, but Windows execution should be confirmed before claiming it.
- GitHub Actions CI: executed on GitHub 2026-12-01 (CST; GitHub recorded 2026-12-02 00:03 UTC) (latest run: success); see the CI badge in the README.
