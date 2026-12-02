"""File Integrity Monitoring (FIM).

Create a baseline of file hashes for a directory, then compare later
scans against it to identify added, modified, and deleted files.

Baseline format (JSON)::

    {
      "root": "/path/to/dir",
      "created_at_utc": "2026-12-01T...",
      "files": {
        "relative/path.txt": {"sha256": "...", "size_bytes": 123,
                              "mtime": 1730000000.0}
      }
    }

Baseline integrity: the baseline file's own SHA-256 is stored
alongside it in ``<baseline>.sha256`` at creation time, and
``load_baseline`` verifies it before trusting the baseline. If the
stored digest does not match, the baseline is rejected — a tampered
baseline must never silently produce a clean report.

Usage::

    python -m security_tools.file_integrity baseline \
        samples/sample-files --out baseline.json
    python -m security_tools.file_integrity check \
        samples/sample-files --baseline baseline.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .file_hash import hash_file

logger = logging.getLogger(__name__)


class BaselineError(Exception):
    """Raised when a baseline is missing, malformed, or tampered with."""


def _baseline_digest_path(baseline_path: Path) -> Path:
    return baseline_path.with_suffix(baseline_path.suffix + ".sha256")


def _digest_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def create_baseline(
    root: Path, exclude: frozenset[Path] | None = None
) -> dict[str, Any]:
    """Hash every regular file under ``root`` and build a baseline dict.

    Paths in ``exclude`` (resolved absolute paths) are skipped — the
    caller uses this to keep the baseline file itself (and its digest
    file) out of the baseline when they live inside the scanned tree.
    """
    if not root.exists() or not root.is_dir():
        raise BaselineError(f"Root must be an existing directory: {root}")
    files: dict[str, dict[str, Any]] = {}
    for entry in sorted(root.rglob("*")):
        if not entry.is_file():
            continue
        if exclude and entry.resolve() in exclude:
            continue
        record = hash_file(entry)
        stat = entry.stat()
        files[str(entry.relative_to(root))] = {
            "sha256": record["sha256"],
            "size_bytes": record["size_bytes"],
            "mtime": stat.st_mtime,
        }
    return {
        "root": str(root.resolve()),
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "files": files,
    }


def save_baseline(baseline: dict[str, Any], path: Path) -> None:
    """Write the baseline JSON and a companion digest file.

    The digest file lets later runs detect tampering with the
    baseline itself. The baseline file is also set read-only where
    the platform supports it (best effort; failure is logged, not fatal).
    An existing baseline is made writable first so re-running the
    baseline command over the same path works instead of failing
    with a permission error.
    """
    if path.exists():
        try:
            path.chmod(0o644)
        except OSError as exc:
            logger.debug("Could not make existing baseline writable: %s", exc)
    path.write_text(json.dumps(baseline, indent=2, sort_keys=True), encoding="utf-8")
    digest_path = _baseline_digest_path(path)
    digest_path.write_text(_digest_file(path) + "\n", encoding="utf-8")
    try:
        path.chmod(0o444)
    except OSError as exc:  # Windows: chmod semantics differ; best effort only
        logger.debug("Could not set baseline read-only: %s", exc)


def load_baseline(path: Path) -> dict[str, Any]:
    """Load a baseline, verifying its stored digest first.

    Raises:
        BaselineError: If the file is missing, malformed, or its
            digest does not match the companion ``.sha256`` file.
    """
    if not path.exists():
        raise BaselineError(f"Baseline file does not exist: {path}")
    digest_path = _baseline_digest_path(path)
    if digest_path.exists():
        expected = digest_path.read_text(encoding="utf-8").strip()
        actual = _digest_file(path)
        if expected != actual:
            raise BaselineError(
                f"Baseline integrity check FAILED for {path}: stored digest "
                "does not match the file. The baseline may have been tampered "
                "with — do not trust a comparison against it."
            )
    else:
        logger.warning(
            "No digest file found for %s; baseline integrity cannot be verified.",
            path,
        )
    try:
        baseline = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BaselineError(f"Baseline is not valid JSON: {exc}") from exc
    if not isinstance(baseline, dict) or "files" not in baseline:
        raise BaselineError("Baseline is malformed: missing 'files' key.")
    return baseline


def compare(
    root: Path, baseline: dict[str, Any], exclude: frozenset[Path] | None = None
) -> dict[str, Any]:
    """Compare the current state of ``root`` against ``baseline``.

    Returns ``{"added", "modified", "deleted", "unchanged",
    "checked_at_utc"}`` — each of the first four is a sorted list of
    relative paths. A file counts as modified when its hash differs;
    size/mtime alone do not trigger a modification. Paths in
    ``exclude`` are skipped (the baseline file itself, when it lives
    inside the scanned tree, must not show up as added or modified).
    """
    current = create_baseline(root, exclude=exclude)
    old_files = baseline["files"]
    new_files = current["files"]
    added = sorted(set(new_files) - set(old_files))
    deleted = sorted(set(old_files) - set(new_files))
    modified = sorted(
        name
        for name in set(old_files) & set(new_files)
        if old_files[name]["sha256"] != new_files[name]["sha256"]
    )
    unchanged = sorted(
        name
        for name in set(old_files) & set(new_files)
        if old_files[name]["sha256"] == new_files[name]["sha256"]
    )
    return {
        "root": str(root.resolve()),
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "added": added,
        "modified": modified,
        "deleted": deleted,
        "unchanged": unchanged,
        "summary": {
            "added": len(added),
            "modified": len(modified),
            "deleted": len(deleted),
            "unchanged": len(unchanged),
        },
    }


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(description="File integrity monitoring.")
    sub = parser.add_subparsers(dest="command", required=True)
    baseline = sub.add_parser("baseline", help="Create a baseline for a directory.")
    baseline.add_argument("root", type=Path)
    baseline.add_argument("--out", type=Path, required=True)
    check = sub.add_parser("check", help="Compare a directory against a baseline.")
    check.add_argument("root", type=Path)
    check.add_argument("--baseline", type=Path, required=True)
    check.add_argument("--json", action="store_true", help="Emit JSON output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    args = build_parser().parse_args(argv)
    try:
        if args.command == "baseline":
            # Keep the baseline file (and its digest) out of the scan
            # when they live inside the directory being baselined,
            # otherwise the baseline would always report itself modified.
            out = args.out.resolve()
            exclude = frozenset({out, _baseline_digest_path(args.out).resolve()})
            baseline = create_baseline(args.root, exclude=exclude)
            save_baseline(baseline, args.out)
            print(f"Baseline created: {len(baseline['files'])} file(s) -> {args.out}")
            return 0
        baseline = load_baseline(args.baseline)
        # The baseline file (and its digest) live in the scanned tree
        # only when the operator put them there; either way, exclude
        # them from the comparison so they never report as added.
        baseline_path = args.baseline.resolve()
        exclude = frozenset(
            {baseline_path, _baseline_digest_path(args.baseline).resolve()}
        )
        report = compare(args.root, baseline, exclude=exclude)
    except BaselineError as exc:
        logger.error("%s", exc)
        return 1
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        summary = report["summary"]
        print(
            f"Added: {summary['added']}, Modified: {summary['modified']}, "
            f"Deleted: {summary['deleted']}, Unchanged: {summary['unchanged']}"
        )
        for kind in ("added", "modified", "deleted"):
            for name in report[kind]:
                print(f"  {kind.upper()}: {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
