# Python Security Automation

[![CI](https://github.com/mizanurhtx/Python-Security-Automation/actions/workflows/ci.yml/badge.svg)](https://github.com/mizanurhtx/Python-Security-Automation/actions/workflows/ci.yml)

Defensive security automation utilities written in Python 3 using only the standard library. Six small, tested tools a SOC analyst or detection engineer can run on Windows or Linux without an API key, a cloud account, or any third-party service.

## 1. Overview

SOC work is repetitive: hash a suspicious file, pull indicators out of a ticket, scan an auth log for brute force, check whether an IP is internal, turn findings into a report, and notice when files on a host change. This repository implements those six tasks as independent, composable command-line tools with unit tests, so each one can be understood, verified, and reused on its own.

## 2. Problem Statement

Analysts often rely on ad-hoc one-off scripts that are untested, undocumented, and unsafe to share. This project replaces that pattern with small tools that validate their input, handle errors explicitly, log instead of printing internals, and never transmit internal data to external services.

## 3. Objectives

- Provide six working defensive automation tools.
- Prove correctness with automated tests (56 tests, all passing).
- Use only the Python standard library for core functionality.
- Run identically on Windows (PowerShell) and Linux.
- Document exact commands and expected outputs.

## 4. Key Features

| Tool | Module | What it does |
|---|---|---|
| File Hash Calculator | `file_hash` | SHA-256 for files and directories, chunked reads |
| IOC Extractor | `ioc_extractor` | IPv4, domains, URLs, MD5/SHA-1/SHA-256 with validation and defang support |
| Log Analyzer | `log_analyzer` | JSONL auth-log brute-force and unusual-activity detection |
| IP Reputation Enrichment | `ip_reputation` | Local classification; external enrichment is optional and refuses private IPs |
| Security Report Generator | `report_generator` | Findings to JSON, CSV, and Markdown; confirmed vs potential |
| File Integrity Monitoring | `file_integrity` | Baseline + comparison (added/modified/deleted) with tamper-checked baseline |

## 5. Technical Architecture

```mermaid
flowchart LR
    A[CLI: python -m security_tools.<tool>] --> B[Tool module]
    B --> C[Standard library only]
    C --> D[Structured output: text / JSON / CSV / Markdown]
    B --> E[Logging + explicit exceptions]
    F[pytest tests] --> B
```

Each tool is a single module with a `main(argv)` entry point returning an exit code, so tools are testable without subprocesses. `file_integrity` reuses `file_hash.hash_file`; no other cross-tool dependencies exist.

## 6. Technology Stack

- Python 3.10+ (developed and tested on Python 3.12.3)
- Standard library only for the tools themselves (`hashlib`, `ipaddress`, `json`, `csv`, `pathlib`, `argparse`, `logging`, `re`)
- pytest 9.2.0, Ruff 0.17.6, Bandit 1.9.4 (development only)
- GitHub Actions for CI (pytest + Ruff + Bandit)

## 7. Repository Structure

```text
Python-Security-Automation/
├── src/security_tools/     # the six tools + __init__.py
├── tests/                  # pytest suite (56 tests)
├── samples/                # synthetic logs, text, files, findings
├── docs/                   # usage, log format, troubleshooting
├── scripts/                # helper scripts (see docs/usage.md)
├── .github/workflows/ci.yml
├── pyproject.toml
├── requirements-dev.txt
├── README.md  SOURCES.md  TESTING.md  CHANGELOG.md  SECURITY.md  CONTRIBUTING.md
└── LICENSE
```

## 8. Installation Instructions

### Windows (PowerShell)

```powershell
git clone https://github.com/mizanurhtx/Python-Security-Automation.git
cd Python-Security-Automation
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
```

### Linux / macOS

```bash
git clone https://github.com/mizanurhtx/Python-Security-Automation.git
cd Python-Security-Automation
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
```

No API keys, no paid services, no network access required. The tools run from the repository root with `PYTHONPATH=src`, or after `pip install -e .`.

## 9. Configuration Instructions

There is no configuration file. Behaviour is controlled by command-line flags:

- `log_analyzer`: `--threshold` (default 5 failures) and `--window` (default 10 minutes).
- `ip_reputation`: local mode is the default; external enrichment requires passing a provider callable in code — there is no bundled provider and no key to configure.
- `file_integrity`: baseline path is given with `--out` / `--baseline`.

## 10. Usage Examples

Run from the repository root (virtual environment active):

```bash
export PYTHONPATH=src   # PowerShell: $env:PYTHONPATH = "src"

python -m security_tools.file_hash samples/sample-files/readme.txt
python -m security_tools.ioc_extractor samples/sample-text.txt
python -m security_tools.log_analyzer samples/sample.log.jsonl
python -m security_tools.ip_reputation 8.8.8.8 10.0.0.5 999.1.1.1
python -m security_tools.report_generator samples/sample-findings.json --markdown report.md
python -m security_tools.file_integrity baseline samples/sample-files --out baseline.json
python -m security_tools.file_integrity check samples/sample-files --baseline baseline.json
```

Full commands with expected output are in [docs/usage.md](docs/usage.md).

## 11. Screenshots or Diagrams

![All six tools running](docs/images/tools-running.png)

*All six tools running against the bundled synthetic samples — `bash scripts/run-samples.sh` (Python 3.12.3, run 2026-12-01). File hash, IOC extraction, log analysis, IP reputation, report generation, and file-integrity baseline + check. Output is verbatim; the commands are in [docs/usage.md](docs/usage.md).*

![Test suite passing](docs/images/tests.png)

*`pytest tests/ -v` (last 38 lines) — 56 passed in 0.22s. Full verbatim output is in [TESTING.md](TESTING.md).*

See the architecture diagram in section 5. CLI output examples are captured verbatim in [docs/usage.md](docs/usage.md) and [TESTING.md](TESTING.md) — they are real program output, not mock-ups. A step-by-step demonstration script (setup, run all six tools, run the tests, run one tool by hand): [docs/demonstrations/python-tools-demo.md](docs/demonstrations/python-tools-demo.md).

## 12. Testing Instructions

```bash
python -m pytest -v        # 56 tests
python -m py_compile src/security_tools/*.py
ruff check src tests
ruff format --check src tests
bandit -r src -ll
```

Results as of 2026-12-01: **56 passed**, Ruff **all checks passed** (check + format), Bandit **0 issues**. Full output is in [TESTING.md](TESTING.md).

**Continuous Integration.** Every push and pull request runs
`.github/workflows/ci.yml` on Python 3.12: Ruff (`ruff check src tests`),
Bandit (`bandit -r src -ll`), then the full pytest suite
(`pytest -v`). The badge at the top of this README shows the latest
result.

## 13. Security Considerations

- No hardcoded credentials anywhere; no network calls in local mode.
- `ip_reputation.enrich_with_provider` raises `ValueError` for private, loopback, link-local, reserved, and multicast addresses — internal IPs are never sent externally.
- `file_integrity` stores a SHA-256 digest of the baseline file and refuses to load a tampered baseline.
- `ioc_extractor` validates candidates with `ipaddress` and DNS label rules instead of trusting regex alone.
- All file paths go through `pathlib`; user input is validated before use.
- See [SECURITY.md](SECURITY.md) for the vulnerability-reporting process.

## 14. Known Limitations

- The log analyzer supports only the documented JSONL auth format (see [docs/log-format.md](docs/log-format.md)); other log shapes need a parser adapter.
- IP reputation in local mode reports classification only — it cannot judge whether a public IP is malicious without an external source, and none is bundled.
- The IOC extractor does not resolve domains or follow URLs, by design (never open a suspicious link automatically).
- File integrity monitoring detects changes; it does not prevent them and is not a replacement for an EDR.
- Detection thresholds are heuristics, not guarantees; tune them per environment.

## 15. Future Development Roadmap

- Syslog/CEF parser adapter for the log analyzer.
- Optional VirusTotal/AbuseIPDB provider examples behind the existing hook (keys via environment variables only).
- Watch-mode for file integrity monitoring.
- A Sigma-style detection export from log-analyzer findings.

## 16. References

See [SOURCES.md](SOURCES.md) for the full source table (Python documentation, NIST SP 800-61 Rev. 3, MITRE ATT&CK, OWASP ASVS).

## 17. License Information

MIT License — see [LICENSE](LICENSE).

## 18. Status

| Area | Status |
|---|---|
| Implementation | Implemented and tested |
| Tests | 56 passed (2026-12-01, Python 3.12.3) |
| Lint (Ruff) | Clean |
| Security scan (Bandit) | 0 issues |
| CI | Workflow in `.github/workflows/ci.yml` — pytest, Ruff, and Bandit on every push and pull request. Executed on GitHub 2026-12-01 (CST; GitHub recorded 2026-12-02 00:03 UTC) — passing (latest run: success). Local results: 56 passed, Ruff check + format clean, Bandit 0 issues |
