"""Tests for the IOC extractor."""

from pathlib import Path

import pytest

from security_tools.ioc_extractor import (
    extract_from_file,
    extract_iocs,
    is_valid_domain,
    is_valid_ipv4,
    refang,
)


def test_valid_ipv4_accepted() -> None:
    assert is_valid_ipv4("203.0.113.10")
    assert is_valid_ipv4("8.8.8.8")


def test_invalid_ipv4_rejected() -> None:
    assert not is_valid_ipv4("999.999.999.999")
    assert not is_valid_ipv4("256.1.1.1")
    assert not is_valid_ipv4("1.2.3")
    assert not is_valid_ipv4("not-an-ip")


def test_domain_validation() -> None:
    assert is_valid_domain("evil.example.com")
    assert not is_valid_domain("report")          # bare word, no TLD
    assert not is_valid_domain("example.")        # trailing dot only
    assert not is_valid_domain("-bad.example.com")
    assert not is_valid_domain("a" * 64 + ".com")  # label too long


def test_extract_ipv4_and_reject_invalid() -> None:
    result = extract_iocs("Saw 203.0.113.10 and 999.999.999.999 today.")
    assert [r["value"] for r in result["ipv4"]] == ["203.0.113.10"]


def test_extract_domain_not_bare_word() -> None:
    result = extract_iocs("The report mentions malware and phishing.")
    assert result["domain"] == []
    result = extract_iocs("Contact evil.example.com for details.")
    assert [r["value"] for r in result["domain"]] == ["evil.example.com"]


def test_extract_url() -> None:
    result = extract_iocs("Visit http://evil.example.com/login?x=1 now.")
    assert result["url"][0]["value"] == "http://evil.example.com/login?x=1"


def test_extract_hashes() -> None:
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    result = extract_iocs(f"hashes {md5} {sha1} {sha256}")
    types = {r["value"]: r["type"] for r in result["hash"]}
    assert types[md5] == "md5"
    assert types[sha1] == "sha1"
    assert types[sha256] == "sha256"


def test_defanged_indicators() -> None:
    result = extract_iocs("See hxxp://evil[.]example[.]com and 10[.]0[.]0[.]1")
    assert result["url"][0]["value"] == "http://evil.example.com"
    assert [r["value"] for r in result["ipv4"]] == ["10.0.0.1"]


def test_duplicates_deduplicated() -> None:
    result = extract_iocs("203.0.113.10 203.0.113.10 203.0.113.10")
    assert len(result["ipv4"]) == 1


def test_refang() -> None:
    assert refang("hxxp://evil[.]example[.]com") == "http://evil.example.com"


def test_extract_from_file(tmp_path: Path) -> None:
    sample = tmp_path / "note.txt"
    sample.write_text("Bad host: 198.51.100.7")
    result = extract_from_file(sample)
    assert [r["value"] for r in result["ipv4"]] == ["198.51.100.7"]


def test_extract_from_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        extract_from_file(tmp_path / "missing.txt")
