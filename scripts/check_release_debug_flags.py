#!/usr/bin/env python3
"""Fail closed if release binaries embed debug-only checkpoint env flags."""
from __future__ import annotations

import argparse
from pathlib import Path
import stat
import sys

FORBIDDEN_FLAGS = (
    "RSIA_CHECKPOINT_ABORT_AT",
    "RSIA_CHECKPOINT_FD_DIR",
)

EXECUTABLE_MAGICS = (
    b"\x7fELF",  # ELF
    b"\xfe\xed\xfa\xce",  # Mach-O 32-bit BE
    b"\xce\xfa\xed\xfe",  # Mach-O 32-bit LE
    b"\xfe\xed\xfa\xcf",  # Mach-O 64-bit BE
    b"\xcf\xfa\xed\xfe",  # Mach-O 64-bit LE
    b"\xca\xfe\xba\xbe",  # Mach-O fat 32-bit
    b"\xbe\xba\xfe\xca",  # Mach-O fat 32-bit swapped
    b"\xca\xfe\xba\xbf",  # Mach-O fat 64-bit
    b"\xbf\xba\xfe\xca",  # Mach-O fat 64-bit swapped
    b"MZ",  # PE/COFF
)


def _is_executable_bytes(data: bytes) -> bool:
    return any(data.startswith(magic) for magic in EXECUTABLE_MAGICS)


def check_binary(path: Path, flags: tuple[str, ...] = FORBIDDEN_FLAGS) -> list[str]:
    try:
        info = path.lstat()
    except OSError as error:
        return [f"{path}: cannot stat binary: {error}"]
    if not stat.S_ISREG(info.st_mode):
        return [f"{path}: not a regular file"]
    if info.st_size == 0:
        return [f"{path}: empty file"]
    try:
        data = path.read_bytes()
    except OSError as error:
        return [f"{path}: cannot read binary: {error}"]
    if not _is_executable_bytes(data):
        return [f"{path}: not a recognized compiled executable binary"]

    errors: list[str] = []
    for flag in flags:
        for encoding in ("utf-8", "utf-16-le"):
            offset = data.find(flag.encode(encoding))
            if offset >= 0:
                errors.append(
                    f"{path}: forbidden debug flag {flag!r} ({encoding}) found at byte offset {offset}"
                )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "binaries",
        nargs="+",
        type=Path,
        help="Compiled release executable binaries to scan.",
    )
    args = parser.parse_args(argv)
    errors: list[str] = []
    for binary in args.binaries:
        errors.extend(check_binary(binary))
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f"RELEASE_DEBUG_FLAGS_OK binaries={len(args.binaries)} flags=0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
