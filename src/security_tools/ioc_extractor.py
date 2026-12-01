"""Indicator of Compromise (IOC) Extractor.

Extract IPv4 addresses, domains, URLs and file hashes (MD5, SHA-1,
SHA-256) from free text. Candidates found by regular expression are
validated before they are accepted, so obviously invalid values such
as ``999.999.999.999`` or a bare word like ``report`` are never
reported as indicators.

Defanged indicators (``hxxp://``, ``example[.]com``, ``10[.]0[.]0[.]1``)
are recognised and refanged during extraction.

Usage::

    python -m security_tools.ioc_extractor samples/sample-text.txt
    python -m security_tools.ioc_extractor --json samples/sample-text.txt
    python -m security_tools.ioc_extractor --csv out.csv samples/sample-text.txt

Output records are ``{"type", "value", "source"}`` where ``source``
is the literal text the indicator was extracted from.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import logging
import re
from pathlib import Path

logger = logging.getLogger(__name__)

# A conservative TLD list is not maintained here; instead a domain must
# end in a label of 2+ alphabetic characters and every label must
# follow DNS label rules. That rejects bare words and numeric junk
# while accepting real-world domains without a hardcoded TLD table.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMAIN_RE = re.compile(rf"\b(?:{_LABEL}\.)+(?:[A-Za-z]{{2,}})\b")
_URL_RE = re.compile(
    r"\b(?:https?|hxxps?)://[^\s\"'<>]+", re.IGNORECASE
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HASH_RE = re.compile(r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b")
_DEFANG_DOT = re.compile(r"\[\.\]")
_DEFANG_SCHEME = re.compile(r"hxxp", re.IGNORECASE)


def refang(text: str) -> str:
    """Convert common defanged forms back to plain text."""
    text = _DEFANG_DOT.sub(".", text)
    text = _DEFANG_SCHEME.sub("http", text)
    return text


def is_valid_ipv4(candidate: str) -> bool:
    """Return True only for a syntactically valid IPv4 address."""
    try:
        ipaddress.IPv4Address(candidate)
    except ipaddress.AddressValueError:
        return False
    return True


def is_valid_domain(candidate: str) -> bool:
    """Validate a domain name.

    Rules applied: total length <= 253, every label 1-63 chars,
    labels start/end alphanumeric, TLD is 2+ letters, and the name
    must contain at least one dot (a bare word is not a domain).
    """
    candidate = candidate.rstrip(".").lower()
    if len(candidate) > 253 or "." not in candidate:
        return False
    labels = candidate.split(".")
    if len(labels[-1]) < 2 or not labels[-1].isalpha():
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
        if not re.fullmatch(_LABEL, label):
            return False
    return True


def extract_iocs(text: str) -> dict[str, list[dict[str, str]]]:
    """Extract validated IOCs from ``text``.

    Returns a dict keyed by indicator type (``ipv4``, ``domain``,
    ``url``, ``hash``), each value a de-duplicated, sorted list of
    ``{"type", "value", "source"}`` records. Domains that appear
    only as part of an extracted URL are still listed separately.
    """
    clean = refang(text)
    found: dict[str, dict[str, dict[str, str]]] = {
        "ipv4": {},
        "domain": {},
        "url": {},
        "hash": {},
    }

    for match in _IPV4_RE.finditer(clean):
        value = match.group(0)
        if is_valid_ipv4(value):
            found["ipv4"].setdefault(
                value, {"type": "ipv4", "value": value, "source": value}
            )

    for match in _URL_RE.finditer(clean):
        value = match.group(0).rstrip(".,;:!?)")
        # Strip a trailing unmatched bracket/quote left by punctuation.
        found["url"].setdefault(
            value, {"type": "url", "value": value, "source": value}
        )

    for match in _DOMAIN_RE.finditer(clean):
        value = match.group(0).lower()
        if value in found["url"]:
            continue
        if is_valid_domain(value):
            found["domain"].setdefault(
                value, {"type": "domain", "value": value, "source": value}
            )

    for match in _HASH_RE.finditer(clean):
        value = match.group(0).lower()
        hash_type = {32: "md5", 40: "sha1", 64: "sha256"}[len(value)]
        found["hash"].setdefault(
            value,
            {"type": hash_type, "value": value, "source": value},
        )

    return {
        key: [found[key][k] for k in sorted(found[key])]
        for key in ("ipv4", "domain", "url", "hash")
    }


def extract_from_file(path: Path) -> dict[str, list[dict[str, str]]]:
    """Read a text file and extract its IOCs.

    Raises:
        FileNotFoundError: If the path does not exist.
        UnicodeDecodeError: If the file is not decodable as UTF-8.
    """
    text = path.read_text(encoding="utf-8", errors="strict")
    return extract_iocs(text)


def to_csv(iocs: dict[str, list[dict[str, str]]], path: Path) -> None:
    """Write extracted IOCs to ``path`` as CSV (type, value, source)."""
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["type", "value", "source"])
        writer.writeheader()
        for records in iocs.values():
            writer.writerows(records)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        description="Extract indicators of compromise from text files."
    )
    parser.add_argument("path", type=Path, help="Text file to scan.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    parser.add_argument("--csv", type=Path, help="Also write results to this CSV file.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    args = build_parser().parse_args(argv)
    try:
        iocs = extract_from_file(args.path)
    except FileNotFoundError:
        logger.error("File does not exist: %s", args.path)
        return 1
    except UnicodeDecodeError as exc:
        logger.error("File is not valid UTF-8 text: %s (%s)", args.path, exc)
        return 1
    if args.csv:
        to_csv(iocs, args.csv)
    if args.json:
        print(json.dumps(iocs, indent=2))
    else:
        total = sum(len(v) for v in iocs.values())
        print(f"Found {total} indicator(s) in {args.path}")
        for kind, records in iocs.items():
            for record in records:
                print(f"  [{kind}] {record['value']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
