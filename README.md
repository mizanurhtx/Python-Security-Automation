# Python Security Automation

Six local Python tools for routine investigation tasks, including indicator extraction, log summarization, file hashing, integrity checks, IP classification, and report generation.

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
