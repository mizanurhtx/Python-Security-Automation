"""File Hash Calculator.

Calculate SHA-256 hashes for a single file or, when explicitly
requested, every regular file under a directory. Files are read in
64 KiB chunks so large files do not exhaust memory.

Usage (from the repository root, inside the virtual environment)::

    python -m security_tools.file_hash samples/sample-files/readme.txt
    python -m security_tools.file_hash --directory samples/sample-files
    python -m security_tools.file_hash --json samples/sample-files/readme.txt

Output is a list of ``{"path", "sha256", "size_bytes"}`` records.
Exit code is 0 on success, 2 on a usage/validation error, 1 when a
file cannot be read (the error is reported per file, not fatal to
the whole scan when scanning a directory).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

CHUNK_SIZE = 65536  # 64 KiB


class FileHashError(Exception):
    """Raised when a file cannot be hashed (missing, unreadable)."""


def hash_file(path: Path) -> dict[str, Any]:
    """Return the SHA-256 digest and size of one file.

    Args:
        path: Path to a regular file.

    Raises:
        FileHashError: If the path does not exist, is not a regular
            file, or cannot be read (permissions, I/O error).
    """
    if not path.exists():
        raise FileHashError(f"File does not exist: {path}")
    if not path.is_file():
        raise FileHashError(f"Not a regular file: {path}")
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(CHUNK_SIZE):
                digest.update(chunk)
    except PermissionError as exc:
        raise FileHashError(f"Permission denied reading {path}: {exc}") from exc
    except OSError as exc:
        raise FileHashError(f"Could not read {path}: {exc}") from exc
    return {
        "path": str(path),
        "sha256": digest.hexdigest(),
        "size_bytes": path.stat().st_size,
    }


def scan_directory(path: Path, recursive: bool = True) -> dict[str, Any]:
    """Scan a directory and hash every regular file in it.

    Args:
        path: Directory to scan.
        recursive: Descend into subdirectories when True.

    Returns:
        ``{"directory": str, "files": [...], "errors": [...]}`` where
        ``errors`` holds one entry per file that could not be read.

    Raises:
        FileHashError: If ``path`` does not exist or is not a directory.
    """
    if not path.exists():
        raise FileHashError(f"Directory does not exist: {path}")
    if not path.is_dir():
        raise FileHashError(f"Not a directory: {path}")
    files: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    iterator = path.rglob("*") if recursive else path.glob("*")
    for entry in sorted(iterator):
        if not entry.is_file():
            continue
        try:
            files.append(hash_file(entry))
        except FileHashError as exc:
            logger.warning("%s", exc)
            errors.append({"path": str(entry), "error": str(exc)})
    return {"directory": str(path), "files": files, "errors": errors}


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        description="Calculate SHA-256 hashes for files or directories."
    )
    parser.add_argument("path", type=Path, help="File or directory to hash.")
    parser.add_argument(
        "--directory",
        action="store_true",
        help="Treat PATH as a directory and hash every file in it.",
    )
    parser.add_argument(
        "--no-recursive",
        action="store_true",
        help="When scanning a directory, do not descend into subdirectories.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of human-readable text.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    args = build_parser().parse_args(argv)
    try:
        if args.directory:
            result: Any = scan_directory(args.path, recursive=not args.no_recursive)
        else:
            result = hash_file(args.path)
    except FileHashError as exc:
        logger.error("%s", exc)
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
    elif args.directory:
        for record in result["files"]:
            print(f'{record["sha256"]}  {record["path"]}')
        for error in result["errors"]:
            print(f'ERROR  {error["path"]}: {error["error"]}', file=sys.stderr)
    else:
        print(f'{result["sha256"]}  {result["path"]}')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
