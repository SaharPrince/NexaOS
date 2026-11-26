#!/usr/bin/env python3
"""Read-only host checks for planning a future NexaOS installer.

This module never enumerates storage devices and never changes disks,
partitions, filesystems, or boot configuration.
"""
from __future__ import annotations

import json
import platform
from pathlib import Path


def _memory_gib() -> float | None:
    try:
        for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
            if line.startswith("MemTotal:"):
                kib = int(line.split()[1])
                return round(kib / (1024 * 1024), 2) if kib > 0 else None
    except (OSError, ValueError, IndexError):
        return None
    return None


def collect_installation_preflight() -> dict[str, object]:
    """Collect a minimal, non-sensitive host report without storage access."""
    firmware = "UEFI" if Path("/sys/firmware/efi").is_dir() else "Legacy BIOS"
    memory = _memory_gib()
    architecture = platform.machine() or "Unknown"
    observations = [
        "This live preview does not include a disk installer.",
        "Storage devices and partitions were not enumerated.",
        "No disk, partition, filesystem, or boot configuration was changed.",
    ]
    if architecture.lower() not in ("x86_64", "amd64"):
        observations.append("The current preview targets amd64; this architecture needs separate validation.")
    if memory is None:
        observations.append("Physical memory could not be read from procfs.")
    return {
        "architecture": architecture,
        "firmware_mode": firmware,
        "memory_gib": memory if memory is not None else "Unknown",
        "installer_available": False,
        "disk_operations_performed": False,
        "observations": observations,
    }


def main() -> int:
    print(json.dumps(collect_installation_preflight(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
