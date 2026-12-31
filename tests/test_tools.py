"""Tests for log_analyzer, ip_reputation, and report_generator."""

import json
from pathlib import Path

import pytest

from security_tools import ip_reputation, report_generator
from security_tools.ip_reputation import classify_ip, enrich_local, enrich_with_provider
from security_tools.log_analyzer import (
    analyze,
    detect_brute_force,
    detect_unusual_auth,
    parse_log_file,
    parse_timestamp,
)
from security_tools.report_generator import (
    ReportError,
    build_report,
    load_findings,
    to_markdown,
    validate_finding,
)

# ---------------------------------------------------------------- log_analyzer

LOG_LINES = [
    '{"timestamp": "2026-11-30T08:00:00Z", "event": "auth_failure", "username": "jdoe", "source_ip": "203.0.113.10"}',
    '{"timestamp": "2026-11-30T08:01:00Z", "event": "auth_failure", "username": "jdoe", "source_ip": "203.0.113.10"}',
    '{"timestamp": "2026-11-30T08:02:00Z", "event": "auth_failure", "username": "jdoe", "source_ip": "203.0.113.10"}',
    '{"timestamp": "2026-11-30T08:03:00Z", "event": "auth_failure", "username": "jdoe", "source_ip": "203.0.113.10"}',
    '{"timestamp": "2026-11-30T08:04:00Z", "event": "auth_failure", "username": "jdoe", "source_ip": "203.0.113.10"}',
    '{"timestamp": "2026-11-30T08:05:00Z", "event": "auth_failure", "username": "jdoe", "source_ip": "203.0.113.10"}',
    '{"timestamp": "2026-11-30T09:00:00Z", "event": "auth_success", "username": "jdoe", "source_ip": "203.0.113.10"}',
    '{"timestamp": "2026-11-30T10:00:00Z", "event": "auth_success", "username": "asmith", "source_ip": "192.0.2.5"}',
    "not json at all",
    '{"timestamp": "2026-11-30T10:01:00Z", "event": "weird_event", "username": "asmith"}',
]


@pytest.fixture()
def log_file(tmp_path: Path) -> Path:
    path = tmp_path / "auth.jsonl"
    path.write_text("\n".join(LOG_LINES) + "\n", encoding="utf-8")
    return path


def test_parse_timestamp_valid() -> None:
    parsed = parse_timestamp("2026-11-30T08:00:00Z")
    assert parsed is not None and parsed.hour == 8


def test_parse_timestamp_invalid_returns_none() -> None:
    assert parse_timestamp("not-a-date") is None
    assert parse_timestamp("") is None


def test_parse_log_file_counts(log_file: Path) -> None:
    parsed = parse_log_file(log_file)
    assert parsed["total_lines"] == 10
    assert parsed["malformed"] == 1
    assert len(parsed["events"]) == 9


def test_brute_force_detected(log_file: Path) -> None:
    events = parse_log_file(log_file)["events"]
    findings = detect_brute_force(events, threshold=5, window_minutes=10)
    keys = {(f["key_type"], f["key"]) for f in findings}
    assert ("username", "jdoe") in keys
    assert ("source_ip", "203.0.113.10") in keys


def test_brute_force_below_threshold(log_file: Path) -> None:
    events = parse_log_file(log_file)["events"]
    assert detect_brute_force(events, threshold=50, window_minutes=10) == []


def test_brute_force_invalid_threshold(log_file: Path) -> None:
    events = parse_log_file(log_file)["events"]
    with pytest.raises(ValueError):
        detect_brute_force(events, threshold=0)


def test_unusual_auth_success_after_failures(log_file: Path) -> None:
    events = parse_log_file(log_file)["events"]
    findings = detect_unusual_auth(events)
    types = {f["type"] for f in findings}
    assert "success_after_failures" in types


def test_analyze_summary(log_file: Path) -> None:
    report = analyze(log_file)
    assert report["parsed_events"] == 9
    assert report["malformed_lines"] == 1
    assert report["event_counts"]["auth_failure"] == 6
    assert report["finding_count"] >= 2


def test_analyze_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        analyze(tmp_path / "missing.jsonl")


# ---------------------------------------------------------------- ip_reputation


def test_classify_public() -> None:
    result = classify_ip("8.8.8.8")
    assert result["classification"] == "public"
    assert result["valid"] is True
    assert result["version"] == 4


def test_classify_private() -> None:
    assert classify_ip("10.0.0.5")["classification"] == "private"
    assert classify_ip("192.168.1.1")["classification"] == "private"
    assert classify_ip("fd00::1")["classification"] == "private"


def test_classify_loopback_and_link_local() -> None:
    assert classify_ip("127.0.0.1")["classification"] == "loopback"
    assert classify_ip("169.254.10.20")["classification"] == "link_local"


def test_classify_invalid() -> None:
    result = classify_ip("999.999.999.999")
    assert result["valid"] is False
    assert result["classification"] == "invalid"
    assert classify_ip("not an ip")["classification"] == "invalid"


def test_enrich_local_never_network() -> None:
    result = enrich_local("203.0.113.10")
    assert result["enrichment_source"] == "local"
    assert "no external lookup" in result["reputation"]


def test_external_enrichment_refuses_private_ip() -> None:
    def fake_provider(ip: str) -> dict:
        return {"reputation": "bad"}

    with pytest.raises(ValueError, match="Refusing external enrichment"):
        enrich_with_provider("10.0.0.5", fake_provider)
    with pytest.raises(ValueError, match="Refusing external enrichment"):
        enrich_with_provider("127.0.0.1", fake_provider)


def test_external_enrichment_public_ok() -> None:
    def fake_provider(ip: str) -> dict:
        return {"reputation": "clean", "provider": "fake"}

    result = enrich_with_provider("8.8.8.8", fake_provider)
    assert result["reputation"] == "clean"
    assert result["enrichment_source"] == "external-provider"


def test_external_enrichment_provider_failure_handled() -> None:
    def broken_provider(ip: str) -> dict:
        raise RuntimeError("API down")

    result = enrich_with_provider("8.8.8.8", broken_provider)
    assert result["enrichment_source"] == "provider-error"


def test_cli_ip_reputation(capsys) -> None:
    assert ip_reputation.main(["8.8.8.8", "10.0.0.1", "bogus"]) == 0
    out = capsys.readouterr().out
    assert "public" in out and "private" in out and "invalid" in out


# ---------------------------------------------------------------- report_generator


def test_validate_finding_defaults() -> None:
    finding = validate_finding({"title": "Test"})
    assert finding["severity"] == "info"
    assert finding["status"] == "potential"
    assert finding["confidence"] == "low"


def test_validate_finding_bad_severity() -> None:
    with pytest.raises(ReportError):
        validate_finding({"title": "T", "severity": "extreme"})


def test_validate_finding_missing_title() -> None:
    with pytest.raises(ReportError):
        validate_finding({"severity": "high"})


def test_build_report_counts() -> None:
    findings = [
        validate_finding({"title": "A", "severity": "high", "status": "confirmed"}),
        validate_finding({"title": "B", "severity": "low", "status": "potential"}),
    ]
    report = build_report(findings)
    assert report["total_findings"] == 2
    assert report["confirmed_count"] == 1
    assert report["potential_count"] == 1
    assert report["severity_counts"]["high"] == 1
    assert report["findings"][0]["title"] == "A"  # sorted by severity


def test_markdown_distinguishes_confirmed_vs_potential() -> None:
    findings = [
        validate_finding({"title": "A", "severity": "high", "status": "confirmed"})
    ]
    text = to_markdown(build_report(findings))
    assert "CONFIRMED" in text
    assert "1 confirmed" in text


def test_load_findings_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "findings.json"
    path.write_text(
        json.dumps([{"title": "X", "severity": "medium"}]), encoding="utf-8"
    )
    assert load_findings(path)[0]["title"] == "X"


def test_load_findings_bad_json(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ReportError):
        load_findings(path)


def test_cli_report_generator(capsys, tmp_path: Path) -> None:
    findings = tmp_path / "f.json"
    findings.write_text(
        json.dumps([{"title": "T1", "severity": "low"}]), encoding="utf-8"
    )
    assert report_generator.main([str(findings)]) == 0
    assert "T1" in capsys.readouterr().out


@pytest.mark.parametrize("minute, expected", [(1, 1), (2, 0), (3, 0)])
def test_auth_sequence_uses_event_time(minute, expected):
    pair = {"username": "pat", "source_ip": "192.0.2.5"}
    good = parse_timestamp("2026-12-01T10:02:00Z")
    bad = parse_timestamp(f"2026-12-01T11:0{minute}:00+01:00")
    success = dict(pair, event="auth_success", _parsed_timestamp=good)
    failure = dict(pair, event="auth_failure", _parsed_timestamp=bad)
    for events in ([success, failure], [failure, success]):
        assert len(detect_unusual_auth(events)) == expected


def test_skip_structured_field_values(tmp_path):
    path = tmp_path / "example.jsonl"
    path.write_text('{"event":[]}\n{"username":{}}\n' + LOG_LINES[0], encoding="utf-8")
    result = parse_log_file(path)
    assert result["malformed"] == 2
    assert len(result["events"]) == 1


def test_inclusive_sliding_boundary():
    events = [
        {
            "username": "pat",
            "event": "auth_failure",
            "_parsed_timestamp": parse_timestamp(f"2026-12-01T10:{minute}:00Z"),
        }
        for minute in ("21", "11", "00")
    ]
    finding = detect_brute_force(events, threshold=2, window_minutes=10)
    assert len(finding) == 1
    assert finding[0]["first_seen"] == "2026-12-01T10:11:00+00:00"
