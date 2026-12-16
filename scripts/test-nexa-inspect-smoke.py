#!/usr/bin/env python3
"""End-to-end smoke test for the built Nexa PE Inspector CLI."""
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def build_minimal_pe64() -> bytes:
    """Build the same minimal PE32+ shape exercised by the Rust parser tests."""
    data = bytearray(0x300)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"

    coff = 0x84
    struct.pack_into("<H", data, coff, 0x8664)  # IMAGE_FILE_MACHINE_AMD64
    struct.pack_into("<H", data, coff + 2, 1)  # one section
    struct.pack_into("<H", data, coff + 16, 0xF0)

    optional = coff + 20
    struct.pack_into("<H", data, optional, 0x20B)  # PE32+
    struct.pack_into("<I", data, optional + 16, 0x1000)
    struct.pack_into("<Q", data, optional + 24, 0x140000000)
    struct.pack_into("<I", data, optional + 32, 0x1000)
    struct.pack_into("<I", data, optional + 36, 0x200)
    struct.pack_into("<I", data, optional + 56, 0x2000)
    struct.pack_into("<I", data, optional + 60, 0x200)
    struct.pack_into("<H", data, optional + 68, 3)  # Windows CUI
    struct.pack_into("<I", data, optional + 108, 16)

    section = optional + 0xF0
    data[section:section + 5] = b".text"
    struct.pack_into("<I", data, section + 8, 0x100)
    struct.pack_into("<I", data, section + 12, 0x1000)
    struct.pack_into("<I", data, section + 16, 0x100)
    struct.pack_into("<I", data, section + 20, 0x200)
    return bytes(data)


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: test-nexa-inspect-smoke.py ABSOLUTE_NEXA_INSPECT_PATH", file=sys.stderr)
        return 2

    helper = Path(sys.argv[1])
    if not helper.is_absolute() or not helper.is_file() or not os.access(helper, os.X_OK):
        print("The supplied Nexa PE Inspector is not an executable absolute path.", file=sys.stderr)
        return 2

    environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    with tempfile.TemporaryDirectory(prefix="nexa-inspect-smoke-") as temporary:
        fixture = Path(temporary) / "minimal-pe64.exe"
        fixture.write_bytes(build_minimal_pe64())
        try:
            result = subprocess.run(
                [str(helper), "inspect", "--json", str(fixture)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                close_fds=True,
                env=environment,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            print(f"Nexa PE Inspector smoke test could not complete: {error}", file=sys.stderr)
            return 1

        if result.returncode != 0:
            print(result.stderr[:1200], file=sys.stderr)
            return 1
        try:
            report = json.loads(result.stdout)
        except json.JSONDecodeError:
            print("Nexa PE Inspector did not return valid JSON.", file=sys.stderr)
            return 1

        if (
            not isinstance(report, dict)
            or report.get("execution") != "NOT_ATTEMPTED"
            or report.get("machine") != "AMD64"
            or report.get("machine_raw") != 0x8664
            or report.get("format") != "PE32+"
            or report.get("imports") != []
        ):
            print("Nexa PE Inspector returned an unexpected report for the PE32+ smoke fixture.", file=sys.stderr)
            return 1

    print("Nexa PE Inspector end-to-end smoke passed (AMD64 PE32+, execution NOT_ATTEMPTED).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
