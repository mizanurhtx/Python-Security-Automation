# Python Security Automation — Demonstration Script

A short, reproducible run of all six tools against the bundled synthetic
samples, plus the test suite. No network access, no external lookups, no
real data. Verified 2026-12-01 (Python 3.12.3, pytest 9.2.0).

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows PowerShell
# source .venv/bin/activate   # Linux / macOS
python -m pip install -r requirements-dev.txt
```

## 1. Run all six tools

```bash
bash scripts/run-samples.sh   # Linux / macOS
# Windows: .\scripts\run-samples.ps1
```

What it does, in order: file hash of a sample file, IOC extraction from
sample text, log analysis of a synthetic JSONL log, IP reputation for a
public / private / invalid address (local mode — no external lookup is
performed), report generation to `/tmp/security-report.md`, and a
file-integrity baseline followed by a check against it.

Actual output (2026-12-01, abridged to the summary lines):

```text
Event counts: {'auth_failure': 6, 'auth_success': 4}
Findings: 4
  [high] repeated_failed_logins: jdoe (username)
  [high] repeated_failed_logins: 203.0.113.10 (source_ip)
  [medium] success_after_failures: jdoe
  [low] off_hours_login: ops-admin
8.8.8.8: public (IPv4) — unknown — local mode (no external lookup performed)
10.0.0.5: private (IPv4) — unknown — local mode (no external lookup performed)
999.1.1.1: invalid IP address
Baseline created: 3 file(s) -> /tmp/baseline.json
Added: 0, Modified: 0, Deleted: 0, Unchanged: 3
All six tools ran successfully.
```

## 2. Run the test suite

```bash
python -m pytest -q
```

Actual output (2026-12-01):

```text
56 passed in 0.15s
```

The suite covers unit, edge-case, invalid-input, and error-handling
scenarios for all six tools. The exact command is also what CI runs
(`.github/workflows/ci.yml`).

## 3. Run one tool by hand

```bash
export PYTHONPATH=src
python -m security_tools.log_analyzer samples/sample.log.jsonl
python -m security_tools.file_hash samples/sample-files/readme.txt
```

Per-tool flags and sample files are documented in
[docs/usage.md](../usage.md).

## Limitations

- IP reputation runs in local mode only: no external threat-intelligence
  lookup is performed, so reputation is always "unknown" for valid IPs.
- All samples are synthetic (TEST-NET addresses, `example.com` domains).
  The tools are defensive utilities, not a production SOC pipeline.
