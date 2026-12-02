"""Security Report Generator.

Turn a list of findings into structured JSON, CSV, and a readable
Markdown report. Every finding carries ``severity`` and
``confidence``, and — critically — a ``status`` of either
``confirmed`` or ``potential``. A potential indicator is never
presented as a confirmed finding.

Finding schema (all fields except ``title`` have defaults)::

    {
      "title": "Repeated failed logins for jdoe",
      "severity": "high",            # critical | high | medium | low | info
      "confidence": "high",          # high | medium | low
      "status": "confirmed",         # confirmed | potential
      "description": "...",
      "source": "log_analyzer",
      "indicators": ["203.0.113.10"],
      "recommendation": "...",
    }

Usage::

    python -m security_tools.report_generator findings.json --markdown report.md
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("high", "medium", "low")
STATUSES = ("confirmed", "potential")


class ReportError(Exception):
    """Raised when findings cannot be validated or written."""


def validate_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalise one finding dict.

    Raises:
        ReportError: On a missing title or an invalid enum value.
    """
    if not isinstance(finding, dict):
        raise ReportError(f"Finding must be an object, got {type(finding).__name__}")
    title = finding.get("title")
    if not title or not isinstance(title, str):
        raise ReportError("Every finding requires a non-empty string 'title'.")
    severity = str(finding.get("severity", "info")).lower()
    confidence = str(finding.get("confidence", "low")).lower()
    status = str(finding.get("status", "potential")).lower()
    if severity not in SEVERITIES:
        raise ReportError(f"Invalid severity '{severity}' for finding '{title}'.")
    if confidence not in CONFIDENCES:
        raise ReportError(f"Invalid confidence '{confidence}' for finding '{title}'.")
    if status not in STATUSES:
        raise ReportError(f"Invalid status '{status}' for finding '{title}'.")
    indicators = finding.get("indicators", [])
    if not isinstance(indicators, list) or not all(
        isinstance(i, str) for i in indicators
    ):
        raise ReportError(f"'indicators' must be a list of strings for '{title}'.")
    return {
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "status": status,
        "description": str(finding.get("description", "")),
        "source": str(finding.get("source", "unspecified")),
        "indicators": indicators,
        "recommendation": str(finding.get("recommendation", "")),
    }


def load_findings(path: Path) -> list[dict[str, Any]]:
    """Load and validate findings from a JSON file (list at top level)."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ReportError(f"Findings file does not exist: {path}") from None
    except json.JSONDecodeError as exc:
        raise ReportError(f"Findings file is not valid JSON: {exc}") from exc
    if not isinstance(raw, list):
        raise ReportError("Findings file must contain a JSON array at the top level.")
    return [validate_finding(item) for item in raw]


def build_report(
    findings: list[dict[str, Any]], title: str = "Security Findings Report"
) -> dict[str, Any]:
    """Build the structured report dict (JSON-serialisable)."""
    severity_rank = {name: index for index, name in enumerate(SEVERITIES)}
    ordered = sorted(findings, key=lambda f: severity_rank[f["severity"]])
    counts = {name: 0 for name in SEVERITIES}
    for finding in findings:
        counts[finding["severity"]] += 1
    return {
        "title": title,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "confirmed_count": sum(1 for f in findings if f["status"] == "confirmed"),
        "potential_count": sum(1 for f in findings if f["status"] == "potential"),
        "severity_counts": counts,
        "findings": ordered,
    }


def write_json(report: dict[str, Any], path: Path) -> None:
    """Write the report as JSON."""
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")


def write_csv(report: dict[str, Any], path: Path) -> None:
    """Write the findings as CSV."""
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "title",
                "severity",
                "confidence",
                "status",
                "source",
                "indicators",
                "recommendation",
            ],
        )
        writer.writeheader()
        for finding in report["findings"]:
            row = dict(finding)
            row["indicators"] = "; ".join(finding["indicators"])
            row.pop("description", None)
            writer.writerow(row)


def to_markdown(report: dict[str, Any]) -> str:
    """Render the report as Markdown text."""
    lines = [
        f"# {report['title']}",
        "",
        f"Generated (UTC): {report['generated_at_utc']}",
        "",
        f"Total findings: {report['total_findings']} "
        f"({report['confirmed_count']} confirmed, "
        f"{report['potential_count']} potential)",
        "",
        "## Severity summary",
        "",
        "| Severity | Count |",
        "|----------|-------|",
    ]
    for severity in SEVERITIES:
        lines.append(f"| {severity} | {report['severity_counts'][severity]} |")
    lines += ["", "## Findings", ""]
    if not report["findings"]:
        lines.append("No findings.")
    for finding in report["findings"]:
        lines.append(
            f"### {finding['title']} "
            f"[{finding['severity'].upper()} / {finding['status'].upper()}]"
        )
        lines.append("")
        if finding["description"]:
            lines.append(finding["description"])
            lines.append("")
        lines.append(f"- Confidence: {finding['confidence']}")
        lines.append(f"- Source: {finding['source']}")
        if finding["indicators"]:
            lines.append(f"- Indicators: {', '.join(finding['indicators'])}")
        if finding["recommendation"]:
            lines.append(f"- Recommendation: {finding['recommendation']}")
        lines.append("")
    return "\n".join(lines)


def write_markdown(report: dict[str, Any], path: Path) -> None:
    """Write the report as Markdown."""
    path.write_text(to_markdown(report), encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        description="Generate security findings reports (JSON, CSV, Markdown)."
    )
    parser.add_argument("findings", type=Path, help="JSON file with a findings array.")
    parser.add_argument("--title", default="Security Findings Report")
    parser.add_argument("--json", type=Path, help="Write JSON report to this path.")
    parser.add_argument("--csv", type=Path, help="Write CSV report to this path.")
    parser.add_argument(
        "--markdown", type=Path, help="Write Markdown report to this path."
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    args = build_parser().parse_args(argv)
    try:
        findings = load_findings(args.findings)
    except ReportError as exc:
        logger.error("%s", exc)
        return 1
    report = build_report(findings, args.title)
    if args.json:
        write_json(report, args.json)
    if args.csv:
        write_csv(report, args.csv)
    if args.markdown:
        write_markdown(report, args.markdown)
    if not (args.json or args.csv or args.markdown):
        print(to_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
