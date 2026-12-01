# Troubleshooting

## `ModuleNotFoundError: No module named 'security_tools'`

You are not running from the repository root, or `PYTHONPATH` is not set.

```bash
# Linux/macOS
export PYTHONPATH=src
# Windows PowerShell
$env:PYTHONPATH = "src"
```

Or install the package in editable mode: `pip install -e .`

## `ModuleNotFoundError: No module named 'pytest'`

The development dependencies are not installed in the active virtual environment:

```bash
python -m pip install -r requirements-dev.txt
```

Make sure the virtual environment is activated first (`.venv`).

## PowerShell: `Activate.ps1 cannot be loaded because running scripts is disabled`

PowerShell's execution policy blocks the activation script. Run (current user only, once):

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

Then re-run `.\.venv\Scripts\Activate.ps1`. Alternatively, call the venv Python directly without activating: `.\.venv\Scripts\python.exe -m pytest`.

## `python` is not recognised on Windows

Use the Python launcher: `py -3.12 -m venv .venv` and `py -m pytest`. If `py` is also missing, reinstall Python from python.org and tick **"Add python.exe to PATH"**.

## Log analyzer reports 0 findings on a file I know has failures

- Check the event value is exactly `auth_failure` (lowercase, underscore).
- Check timestamps parse (ISO 8601, e.g. `2026-11-30T08:00:00Z`).
- Check the threshold/window: 5 failures spread over more than 10 minutes will not fire with defaults — try `--threshold 3 --window 60`.

## File integrity check says the baseline is tampered with

Do not edit `baseline.json` by hand — its companion `.sha256` digest will no longer match. Re-create the baseline instead:

```bash
python -m security_tools.file_integrity baseline <dir> --out baseline.json
```

## IOC extractor misses a domain

The extractor requires a dot and a 2+ letter TLD, and every label must follow DNS rules. Bare words (`report`) and numeric strings (`1.2.3`) are rejected by design. If a real domain is missed, check for unusual characters or a missing TLD.

## Tests fail with `ModuleNotFoundError`

`pyproject.toml` sets `pythonpath = ["src"]` for pytest. Run pytest from the repository root, not from inside `tests/`.
