# Usage Guide

All commands run from the repository root with the virtual environment active.
Set `PYTHONPATH=src` once per shell, or install the package with `pip install -e .`.

## Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
export PYTHONPATH=src
```

## Windows (PowerShell)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
$env:PYTHONPATH = "src"
```

## Tool 1 — File Hash Calculator

```bash
python -m security_tools.file_hash samples/sample-files/readme.txt
```

Expected output (hash is for the shipped sample file):

```text
d9873283bf0605aeef47779450f7ac6f4ef7e4b6ddcb7f03d00ea713aca31d80  samples/sample-files/readme.txt
```

Directory scan:

```bash
python -m security_tools.file_hash --directory samples/sample-files
python -m security_tools.file_hash --directory --json samples/sample-files
```

Missing file:

```bash
python -m security_tools.file_hash does-not-exist.txt
# ERROR: File does not exist: does-not-exist.txt   (exit code 1)
```

## Tool 2 — IOC Extractor

```bash
python -m security_tools.ioc_extractor samples/sample-text.txt
```

Expected output:

```text
Found 9 indicator(s) in samples/sample-text.txt
  [ipv4] 198.51.100.7
  [ipv4] 203.0.113.10
  [domain] c2.malicious-example.net
  [domain] evil-example.com
  [domain] login-update.evil-example.com
  [url] http://login-update.evil-example.com/verify
  [url] https://evil-example.com/reset?token=abc123
  [hash] d41d8cd98f00b204e9800998ecf8427e
  [hash] e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

Note that `999.999.999.999`, the bare word `report`, and `1.2.3` are correctly rejected.

```bash
python -m security_tools.ioc_extractor --json samples/sample-text.txt
python -m security_tools.ioc_extractor --csv iocs.csv samples/sample-text.txt
```

## Tool 3 — Log Analyzer

```bash
python -m security_tools.log_analyzer samples/sample.log.jsonl
```

Expected output:

```text
Analyzed 10 events (0 malformed lines skipped)
Event counts: {'auth_failure': 6, 'auth_success': 4}
Findings: 4
  [high] repeated_failed_logins: jdoe (username)
  [high] repeated_failed_logins: 203.0.113.10 (source_ip)
  [medium] success_after_failures: jdoe
  [low] off_hours_login: ops-admin
```

Custom threshold and window:

```bash
python -m security_tools.log_analyzer --threshold 3 --window 15 samples/sample.log.jsonl
python -m security_tools.log_analyzer --json samples/sample.log.jsonl
```

## Tool 4 — IP Reputation Enrichment

```bash
python -m security_tools.ip_reputation 8.8.8.8 10.0.0.5 999.1.1.1
```

Expected output:

```text
8.8.8.8: public (IPv4) — unknown — local mode (no external lookup performed)
10.0.0.5: private (IPv4) — unknown — local mode (no external lookup performed)
999.1.1.1: invalid IP address
```

## Tool 5 — Security Report Generator

```bash
python -m security_tools.report_generator samples/sample-findings.json --markdown report.md
python -m security_tools.report_generator samples/sample-findings.json --json report.json --csv report.csv
```

With no output flags, the Markdown report prints to stdout. The sample produces
"Total findings: 2 (1 confirmed, 1 potential)".

## Tool 6 — File Integrity Monitoring

```bash
python -m security_tools.file_integrity baseline samples/sample-files --out baseline.json
python -m security_tools.file_integrity check samples/sample-files --baseline baseline.json
```

Expected output:

```text
Baseline created: 3 file(s) -> baseline.json
Added: 0, Modified: 0, Deleted: 0, Unchanged: 3
```

Try it: edit `samples/sample-files/notes.txt`, re-run `check`, and the file appears under `MODIFIED`. Restore it afterwards with `git checkout -- samples/sample-files/notes.txt` (or re-create the baseline). Do not edit `baseline.json` directly — the integrity check will reject it.
