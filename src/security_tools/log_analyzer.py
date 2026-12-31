"""JSONL Log Analyzer.

Parse structured JSON-lines authentication logs and detect repeated
failed logins plus unusual authentication activity.

Log format (see docs/log-format.md)::

    {"timestamp": "2026-11-30T08:15:00Z", "event": "auth_failure",
     "username": "jdoe", "source_ip": "203.0.113.10",
     "destination": "vpn-gw-01", "auth_method": "password"}

Supported ``event`` values: ``auth_success``, ``auth_failure``.
Other event names keep their own counts and are ignored for
detection purposes. Malformed lines are counted, logged, and
skipped — they never abort the analysis.

Detection:

* Repeated failed logins: ``threshold`` failures for one username
  (or one source IP) inside a sliding ``window_minutes`` window.
* Unusual activity: successful logins from an IP that previously
  produced failures for the same user, and logins outside the
  configured ``business_hours`` (UTC) window.

Usage::

    python -m security_tools.log_analyzer samples/sample.log.jsonl
    python -m security_tools.log_analyzer --threshold 5 \
        --window 10 samples/sample.log.jsonl
"""

from __future__ import annotations

import argparse
import json
import logging
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_THRESHOLD = 5
DEFAULT_WINDOW_MINUTES = 10


def parse_timestamp(value: str) -> datetime | None:
    """Parse an ISO-8601 timestamp (``Z`` suffix accepted).

    Returns an aware UTC datetime, or None when unparsable.
    """
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.astimezone(timezone.utc)
    except OverflowError:
        return None


def parse_log_file(path: Path) -> dict[str, Any]:
    """Parse a JSONL log file.

    Returns ``{"events": [...], "malformed": n, "total_lines": n}``.
    Each event is the decoded JSON object with an added
    ``_parsed_timestamp`` key (datetime or None).
    """
    events: list[dict[str, Any]] = []
    malformed = 0
    total = 0
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            total += 1
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                logger.warning("Skipping malformed JSON on line %d", total)
                continue
            if not isinstance(record, dict):
                malformed += 1
                logger.warning("Skipping non-object record on line %d", total)
                continue
            keys = ("event", "username", "source_ip")
            if any(not isinstance(record.get(k, ""), str) for k in keys):
                malformed += 1
                logger.warning("Skipping invalid field type on line %d", total)
                continue
            record["_parsed_timestamp"] = parse_timestamp(record.get("timestamp", ""))
            events.append(record)
    return {"events": events, "malformed": malformed, "total_lines": total}


def detect_brute_force(
    events: list[dict[str, Any]],
    threshold: int = DEFAULT_THRESHOLD,
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
) -> list[dict[str, Any]]:
    """Detect repeated failed logins per username and per source IP.

    A detection fires when ``threshold`` or more failures for the
    same key occur within any ``window_minutes`` sliding window.
    Each key produces at most one finding (the earliest window).
    """
    if threshold < 1:
        raise ValueError("threshold must be >= 1")
    if window_minutes < 1:
        raise ValueError("window_minutes must be >= 1")
    window = timedelta(minutes=window_minutes)
    findings: list[dict[str, Any]] = []
    for key_name in ("username", "source_ip"):
        grouped: dict[str, list[datetime]] = defaultdict(list)
        for event in events:
            if event.get("event") != "auth_failure":
                continue
            stamp = event.get("_parsed_timestamp")
            key = event.get(key_name)
            if stamp is None or not key:
                continue
            grouped[str(key)].append(stamp)
        for key, stamps in grouped.items():
            stamps.sort()
            end = 0
            for start_index, start in enumerate(stamps):
                while end < len(stamps) and stamps[end] - start <= window:
                    end += 1
                count = end - start_index
                if count >= threshold:
                    findings.append(
                        {
                            "type": "repeated_failed_logins",
                            "key_type": key_name,
                            "key": key,
                            "count": count,
                            "window_minutes": window_minutes,
                            "first_seen": start.isoformat(),
                            "severity": "high",
                            "confidence": "high",
                        }
                    )
                    break
    return findings


def detect_unusual_auth(
    events: list[dict[str, Any]],
    business_hours: tuple[int, int] = (6, 22),
) -> list[dict[str, Any]]:
    """Flag unusual authentication activity.

    * ``success_after_failures``: a successful login from an IP
      that had failures for the same user at an earlier timestamp.
    * ``off_hours_login``: a successful login outside
      ``business_hours`` (UTC hours, start inclusive, end exclusive).
    """
    earliest: dict[tuple[str, str], datetime] = {}
    for event in events:
        stamp = event.get("_parsed_timestamp")
        if event.get("event") != "auth_failure" or stamp is None:
            continue
        pair = (event.get("username", ""), event.get("source_ip", ""))
        if all(part.strip() for part in pair):
            earliest[pair] = min(stamp, earliest.get(pair, stamp))
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for event in events:
        if event.get("event") != "auth_success":
            continue
        user = str(event.get("username", ""))
        ip = str(event.get("source_ip", ""))
        stamp = event.get("_parsed_timestamp")
        failure = earliest.get((user, ip))
        if (
            failure is not None
            and stamp is not None
            and failure < stamp
            and (user, ip) not in seen
        ):
            seen.add((user, ip))
            findings.append(
                {
                    "type": "success_after_failures",
                    "username": user,
                    "source_ip": ip,
                    "severity": "medium",
                    "confidence": "medium",
                    "note": "Successful login from an IP that previously "
                    "failed authentication for this user.",
                }
            )
        if stamp is not None and not (
            business_hours[0] <= stamp.hour < business_hours[1]
        ):
            findings.append(
                {
                    "type": "off_hours_login",
                    "username": user,
                    "source_ip": ip,
                    "timestamp": stamp.isoformat(),
                    "severity": "low",
                    "confidence": "low",
                    "note": "Successful login outside configured business hours (UTC).",
                }
            )
    return findings


def analyze(
    path: Path,
    threshold: int = DEFAULT_THRESHOLD,
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
) -> dict[str, Any]:
    """Run the full analysis and return a summary report dict."""
    parsed = parse_log_file(path)
    events = parsed["events"]
    counts = Counter(event.get("event", "missing") for event in events)
    users = Counter(str(e.get("username", "")) for e in events if e.get("username"))
    top_ips = Counter(str(e.get("source_ip", "")) for e in events if e.get("source_ip"))
    findings = detect_brute_force(events, threshold, window_minutes)
    findings.extend(detect_unusual_auth(events))
    return {
        "source_file": str(path),
        "total_lines": parsed["total_lines"],
        "parsed_events": len(events),
        "malformed_lines": parsed["malformed"],
        "event_counts": dict(counts),
        "unique_users": len(users),
        "top_source_ips": dict(top_ips.most_common(5)),
        "threshold": threshold,
        "window_minutes": window_minutes,
        "findings": findings,
        "finding_count": len(findings),
    }


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        description="Analyze JSONL authentication logs for brute-force activity."
    )
    parser.add_argument("path", type=Path, help="JSONL log file to analyze.")
    parser.add_argument(
        "--threshold",
        type=int,
        default=DEFAULT_THRESHOLD,
        help="Failures that trigger a finding (default 5).",
    )
    parser.add_argument(
        "--window",
        type=int,
        default=DEFAULT_WINDOW_MINUTES,
        help="Sliding window in minutes (default 10).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    args = build_parser().parse_args(argv)
    if not args.path.exists():
        logger.error("File does not exist: %s", args.path)
        return 1
    if args.threshold < 1 or args.window < 1:
        logger.error("threshold and window must both be >= 1")
        return 2
    report = analyze(args.path, args.threshold, args.window)
    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print(
            f"Analyzed {report['parsed_events']} events "
            f"({report['malformed_lines']} malformed lines skipped)"
        )
        print(f"Event counts: {report['event_counts']}")
        print(f"Findings: {report['finding_count']}")
        for finding in report["findings"]:
            subject = finding.get("key") or finding.get("username", "")
            detail = f" ({finding['key_type']})" if "key_type" in finding else ""
            print(f"  [{finding['severity']}] {finding['type']}: {subject}{detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
