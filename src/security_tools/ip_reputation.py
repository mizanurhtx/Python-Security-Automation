"""IP Reputation Enrichment (local mode by default).

Classify an IP address and, optionally, enrich public IPs with an
external reputation source.

Classification uses the standard library ``ipaddress`` module only:

* ``private`` — RFC 1918 / ULA space
* ``loopback`` — 127.0.0.0/8, ::1
* ``link_local`` — 169.254.0.0/16, fe80::/10
* ``reserved`` — other IANA-reserved space
* ``multicast`` — 224.0.0.0/4
* ``public`` — globally routable
* ``invalid`` — not a parseable IP address

Safety rule (enforced, not advisory): private, loopback, link-local
and reserved addresses are NEVER sent to an external service. Any
external enrichment hook must refuse them. The default mode is
local-only and performs no network access at all.

Optional external enrichment is provided as a hook:
``enrich_with_provider(ip, provider)`` accepts a callable that
takes a public IP string and returns a dict. No provider is
bundled and no API key is stored anywhere in this project.

Usage::

    python -m security_tools.ip_reputation 8.8.8.8 10.0.0.5 999.1.1.1
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
from typing import Any, Callable

logger = logging.getLogger(__name__)

# Address types that must never leave the local environment.
NON_ROUTABLE = {"private", "loopback", "link_local", "reserved", "multicast"}


def classify_ip(value: str) -> dict[str, Any]:
    """Classify one IP address string.

    Returns ``{"input", "valid", "version", "classification",
    "is_global", "is_private"}``. ``valid`` is False for unparsable
    input and ``classification`` is then ``"invalid"``.
    """
    value = value.strip()
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return {
            "input": value,
            "valid": False,
            "version": None,
            "classification": "invalid",
            "is_global": False,
            "is_private": False,
        }
    if address.is_loopback:
        classification = "loopback"
    elif address.is_link_local:
        classification = "link_local"
    elif address.is_multicast:
        classification = "multicast"
    elif address.is_private:
        classification = "private"
    elif address.is_reserved:
        classification = "reserved"
    elif address.is_global:
        classification = "public"
    else:
        classification = "reserved"
    return {
        "input": value,
        "valid": True,
        "version": address.version,
        "classification": classification,
        "is_global": bool(address.is_global),
        "is_private": bool(address.is_private),
    }


def enrich_local(value: str) -> dict[str, Any]:
    """Local-only enrichment: classification plus safe context.

    No network access. The ``reputation`` field is deliberately
    ``"unknown — local mode"``: without an external source no
    reputation verdict can be given, and this tool does not invent one.
    """
    result = classify_ip(value)
    result["reputation"] = "unknown — local mode (no external lookup performed)"
    result["enrichment_source"] = "local"
    return result


def enrich_with_provider(
    value: str,
    provider: Callable[[str], dict[str, Any]],
) -> dict[str, Any]:
    """Enrich a PUBLIC IP using an external provider callable.

    Args:
        value: IP address string.
        provider: Callable receiving the IP string and returning a
            dict of provider results. The caller supplies this; no
            provider is bundled with this project.

    Raises:
        ValueError: If the IP is not public (private/loopback/
            link-local/reserved/multicast/invalid). Private IPs are
            never transmitted to an external service.
    """
    result = classify_ip(value)
    if result["classification"] in NON_ROUTABLE or not result["valid"]:
        raise ValueError(
            f"Refusing external enrichment for non-public IP "
            f"'{value}' (classification: {result['classification']}). "
            "Private and reserved addresses must never be sent to "
            "external reputation services."
        )
    try:
        provider_result = provider(value)
    except Exception as exc:  # provider failures must not crash the caller
        logger.warning("External provider failed for %s: %s", value, exc)
        result["reputation"] = "unknown — provider error"
        result["enrichment_source"] = "provider-error"
        result["provider_error"] = str(exc)
        return result
    if not isinstance(provider_result, dict):
        raise TypeError("Provider must return a dict.")
    result.update(provider_result)
    result["enrichment_source"] = "external-provider"
    return result


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        description="Classify IP addresses (local mode, no network access)."
    )
    parser.add_argument("ips", nargs="+", help="IP address(es) to classify.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    args = build_parser().parse_args(argv)
    results = [enrich_local(ip) for ip in args.ips]
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for result in results:
            print(
                f"{result['input']}: {result['classification']}"
                f" (IPv{result['version']}) — {result['reputation']}"
                if result["valid"]
                else f"{result['input']}: invalid IP address"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
