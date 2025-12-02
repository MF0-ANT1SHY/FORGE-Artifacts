#!/usr/bin/env python3

"""
Utility script to locate audit result JSON files that mention a specific CWE.

Example:
    python script/find_cwe.py CWE-79
    python script/find_cwe.py CWE-416 --root /path/to/json/files
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Iterable


def iter_json_files(root: Path) -> Iterable[Path]:
    """Yield all *.json files under the provided root directory."""
    if not root.exists():
        raise FileNotFoundError(f"Search root does not exist: {root}")
    yield from root.rglob("*.json")


def file_contains(path: Path, needle: str) -> bool:
    """Return True when the file contains the needle (case-insensitive)."""
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                if needle in line.lower():
                    return True
    except OSError as exc:
        print(f"Failed to read {path}: {exc}", file=sys.stderr)
    return False


def parse_args() -> argparse.Namespace:
    repo_root = Path(__file__).resolve().parent.parent
    default_root = repo_root / "dataset" / "results"

    parser = argparse.ArgumentParser(
        description=(
            "Search for JSON files mentioning a specific CWE identifier "
            "and print their absolute paths."
        )
    )
    parser.add_argument(
        "cwe",
        help="CWE identifier to search for (e.g., CWE-79).",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=default_root,
        help=f"Directory to search (defaults to {default_root}).",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    needle = args.cwe.lower()
    root = args.root.resolve()

    matches = []
    for json_path in iter_json_files(root):
        if file_contains(json_path, needle):
            matches.append(json_path.resolve())

    if matches:
        for path in matches:
            print(path)
        return 0

    print(f"No JSON files under {root} mention '{args.cwe}'.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

