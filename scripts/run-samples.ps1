# Run every tool once against the bundled synthetic samples.
# Windows PowerShell. Requires the virtual environment to be active and
# $env:PYTHONPATH = "src" (or `pip install -e .`).
$ErrorActionPreference = "Stop"
$env:PYTHONPATH = "src"
function Invoke-Sample {
    & python @args
    if ($LASTEXITCODE -ne 0) { throw "Python exited with code $LASTEXITCODE" }
}
$work = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    Invoke-Sample -m security_tools.file_hash samples/sample-files/readme.txt
    Invoke-Sample -m security_tools.ioc_extractor samples/sample-text.txt
    Invoke-Sample -m security_tools.log_analyzer samples/sample.log.jsonl
    Invoke-Sample -m security_tools.ip_reputation 8.8.8.8 10.0.0.5 999.1.1.1
    Invoke-Sample -m security_tools.report_generator samples/sample-findings.json --markdown "$work\security-report.md"
    Invoke-Sample -m security_tools.file_integrity baseline samples/sample-files --out "$work\baseline.json"
    Invoke-Sample -m security_tools.file_integrity check samples/sample-files --baseline "$work\baseline.json"
    Write-Host "All six tools ran successfully."
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
