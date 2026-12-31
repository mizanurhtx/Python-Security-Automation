# Python Security Automation

Six local Python tools for routine investigation tasks, including indicator extraction, log summarization, file hashing, integrity checks, IP classification, and report generation.

## Try all six tools

From the project root with Python 3.12, run `.\scripts\run-samples.ps1` in PowerShell or `bash scripts/run-samples.sh` on macOS or Linux. The scripts use local fixtures, isolate temporary reports and stop on failure. You should see 10 login events, four findings and three unchanged files.

For a single Windows check, run `$env:PYTHONPATH = "src"` followed by `python -m security_tools.log_analyzer samples/sample.log.jsonl`. For a negative control, make a copy and move the successful jdoe login to 07:59 UTC. The success-after-failures finding should disappear. Only strictly earlier failures count, regardless of file order. Timestamps without an offset are assumed to be UTC.

## Walkthrough

Run the log analyzer against the bundled synthetic JSONL, then compare its summary with the source events. Use the [usage guide](docs/usage.md) to repeat the exercise with the indicator extractor or file integrity checker.

Run these commands from the repository root with a Python virtual environment active.

```bash
python -m pip install -r requirements-dev.txt
export PYTHONPATH=src
python -m security_tools.log_analyzer samples/sample.log.jsonl
```

## Validation and scope

The tools run locally. IP categorization provides address context, and the test suite documents the supported inputs and edge cases.

[Testing notes](TESTING.md) · [CI runs](https://github.com/mizanurhtx/Python-Security-Automation/actions) · [Sources](SOURCES.md) · [License](LICENSE)
