"""Tests for file_hash and file_integrity."""

import hashlib
import json
from pathlib import Path

import pytest

from security_tools import file_hash
from security_tools.file_hash import FileHashError, hash_file, scan_directory
from security_tools.file_integrity import (
    BaselineError,
    compare,
    create_baseline,
    load_baseline,
    save_baseline,
)


def test_hash_file_matches_hashlib(tmp_path: Path) -> None:
    target = tmp_path / "a.txt"
    target.write_bytes(b"hello world")
    result = hash_file(target)
    assert result["sha256"] == hashlib.sha256(b"hello world").hexdigest()
    assert result["size_bytes"] == 11


def test_hash_file_empty(tmp_path: Path) -> None:
    target = tmp_path / "empty.txt"
    target.write_bytes(b"")
    assert hash_file(target)["sha256"] == hashlib.sha256(b"").hexdigest()


def test_hash_file_large_chunked(tmp_path: Path) -> None:
    target = tmp_path / "big.bin"
    data = b"A" * (200_000)  # spans multiple 64 KiB chunks
    target.write_bytes(data)
    assert hash_file(target)["sha256"] == hashlib.sha256(data).hexdigest()


def test_hash_file_missing_raises(tmp_path: Path) -> None:
    with pytest.raises(FileHashError):
        hash_file(tmp_path / "nope.txt")


def test_hash_file_directory_raises(tmp_path: Path) -> None:
    with pytest.raises(FileHashError):
        hash_file(tmp_path)


def test_scan_directory_recursive(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.txt").write_text("a")
    (tmp_path / "sub" / "b.txt").write_text("b")
    result = scan_directory(tmp_path)
    assert len(result["files"]) == 2
    assert result["errors"] == []


def test_scan_directory_non_recursive(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.txt").write_text("a")
    (tmp_path / "sub" / "b.txt").write_text("b")
    result = scan_directory(tmp_path, recursive=False)
    assert len(result["files"]) == 1


def test_scan_directory_missing_raises(tmp_path: Path) -> None:
    with pytest.raises(FileHashError):
        scan_directory(tmp_path / "missing")


def test_baseline_round_trip(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("hello")
    baseline = create_baseline(tmp_path)
    out = tmp_path / "baseline.json"
    save_baseline(baseline, out)
    loaded = load_baseline(out)
    assert loaded["files"] == baseline["files"]


def test_compare_no_changes(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("hello")
    baseline = create_baseline(tmp_path)
    report = compare(tmp_path, baseline)
    assert report["summary"] == {
        "added": 0,
        "modified": 0,
        "deleted": 0,
        "unchanged": 1,
    }


def test_compare_detects_added_modified_deleted(tmp_path: Path) -> None:
    (tmp_path / "keep.txt").write_text("keep")
    (tmp_path / "change.txt").write_text("v1")
    (tmp_path / "gone.txt").write_text("gone")
    baseline = create_baseline(tmp_path)
    (tmp_path / "change.txt").write_text("v2")
    (tmp_path / "gone.txt").unlink()
    (tmp_path / "new.txt").write_text("new")
    report = compare(tmp_path, baseline)
    assert report["added"] == ["new.txt"]
    assert report["modified"] == ["change.txt"]
    assert report["deleted"] == ["gone.txt"]
    assert report["unchanged"] == ["keep.txt"]


def test_tampered_baseline_rejected(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("hello")
    baseline = create_baseline(tmp_path)
    out = tmp_path / "baseline.json"
    save_baseline(baseline, out)
    out.chmod(0o644)
    data = json.loads(out.read_text())
    data["files"]["a.txt"]["sha256"] = "0" * 64
    out.write_text(json.dumps(data))
    with pytest.raises(BaselineError, match="integrity check FAILED"):
        load_baseline(out)


def test_load_baseline_missing_raises(tmp_path: Path) -> None:
    with pytest.raises(BaselineError):
        load_baseline(tmp_path / "nope.json")


def test_cli_hash_file(capsys, tmp_path: Path) -> None:
    target = tmp_path / "a.txt"
    target.write_text("x")
    assert file_hash.main([str(target)]) == 0
    assert hashlib.sha256(b"x").hexdigest() in capsys.readouterr().out


def test_baseline_can_be_recreated_over_same_path(tmp_path: Path) -> None:
    # save_baseline sets the file read-only; re-running the baseline
    # command over the same path must still work (it used to crash
    # with PermissionError for non-root users).
    (tmp_path / "a.txt").write_text("hello")
    out = tmp_path / "baseline.json"
    save_baseline(create_baseline(tmp_path), out)
    save_baseline(create_baseline(tmp_path), out)
    loaded = load_baseline(out)
    assert "a.txt" in loaded["files"]
    assert loaded["files"]["a.txt"]["sha256"] == hash_file(tmp_path / "a.txt")["sha256"]


def test_baseline_file_excluded_when_inside_scanned_dir(tmp_path: Path) -> None:
    # Writing the baseline inside the directory being scanned must not
    # include the baseline (or its digest) in the baseline itself.
    (tmp_path / "a.txt").write_text("hello")
    out = tmp_path / "baseline.json"
    baseline = create_baseline(
        tmp_path,
        exclude=frozenset(
            {out.resolve(), out.with_suffix(out.suffix + ".sha256").resolve()}
        ),
    )
    assert "baseline.json" not in baseline["files"]
    assert "baseline.json.sha256" not in baseline["files"]
    assert list(baseline["files"]) == ["a.txt"]


def test_compare_ignores_baseline_files_in_scanned_dir(tmp_path: Path) -> None:
    # A check against a baseline stored inside the scanned directory
    # must not report the baseline or its digest as added files.
    (tmp_path / "a.txt").write_text("hello")
    out = tmp_path / "baseline.json"
    save_baseline(create_baseline(tmp_path), out)
    baseline = load_baseline(out)
    digest = out.with_suffix(out.suffix + ".sha256")
    report = compare(
        tmp_path, baseline, exclude=frozenset({out.resolve(), digest.resolve()})
    )
    assert report["summary"] == {
        "added": 0,
        "modified": 0,
        "deleted": 0,
        "unchanged": 1,
    }


def test_cli_missing_file_returns_1(capsys) -> None:
    assert file_hash.main(["/definitely/not/here.txt"]) == 1
