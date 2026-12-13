#!/usr/bin/env python3
"""Offline symbolization helper for sidecar crash stacks containing build_id + rel_addr.

Usage:
  python scripts/symbolize_crash.py --symbol-file path/to/sidecar.debug --addrs 0x1234 0x5678
  python scripts/symbolize_crash.py --symbol-file path/to/sidecar.debug --report crash.json
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List


def resolve_symbolizer(symbol_file: Path) -> List[str]:
    suffix = symbol_file.suffix.lower()
    if shutil.which("llvm-symbolizer"):
        return ["llvm-symbolizer", "--obj", str(symbol_file), "--pretty-print"]
    if suffix != ".pdb" and shutil.which("addr2line"):
        return ["addr2line", "-f", "-C", "-e", str(symbol_file)]
    if sys.platform == "darwin" and shutil.which("atos"):
        return ["atos", "-o", str(symbol_file)]
    raise RuntimeError(
        "No symbolizer binary found on PATH (install llvm-symbolizer or binutils addr2line)"
    )


def extract_addrs_from_report(report_path: Path) -> List[str]:
    data = json.loads(report_path.read_text(encoding="utf-8"))
    stack = data.get("stack")
    if not isinstance(stack, list):
        errors = data.get("errors")
        if isinstance(errors, list) and errors:
            stack = errors[0].get("stack")
    if not isinstance(stack, list):
        return []
    addrs: List[str] = []
    for frame in stack:
        if isinstance(frame, dict) and isinstance(frame.get("rel_addr"), str):
            addrs.append(frame["rel_addr"])
    return addrs


def symbolize(symbol_file: Path, addrs: List[str]) -> str:
    if not addrs:
        return ""
    cmd = resolve_symbolizer(symbol_file) + addrs
    proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
    return proc.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline sidecar stack symbolizer")
    parser.add_argument("--symbol-file", required=True, type=Path)
    parser.add_argument("--report", type=Path, help="Optional crash/error JSON containing rel_addr frames")
    parser.add_argument("--addrs", nargs="*", default=[], help="Relative hex addresses (e.g. 0x1a2b)")
    args = parser.parse_args()

    addrs = list(args.addrs)
    if args.report:
        addrs.extend(extract_addrs_from_report(args.report))
    if not addrs:
        print("No rel_addr frames found to symbolize.", file=sys.stderr)
        return 1
    print(symbolize(args.symbol_file, addrs))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
