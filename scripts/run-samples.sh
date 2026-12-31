#!/usr/bin/env bash
# Run every tool once against the bundled synthetic samples.
# Linux/macOS. Requires the virtual environment to be active and
# PYTHONPATH=src (or `pip install -e .`).
set -euo pipefail
export PYTHONPATH=src
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python -m security_tools.file_hash samples/sample-files/readme.txt
python -m security_tools.ioc_extractor samples/sample-text.txt
python -m security_tools.log_analyzer samples/sample.log.jsonl
python -m security_tools.ip_reputation 8.8.8.8 10.0.0.5 999.1.1.1
python -m security_tools.report_generator samples/sample-findings.json --markdown "$work/security-report.md"
python -m security_tools.file_integrity baseline samples/sample-files --out "$work/baseline.json"
python -m security_tools.file_integrity check samples/sample-files --baseline "$work/baseline.json"
echo "All six tools ran successfully."
