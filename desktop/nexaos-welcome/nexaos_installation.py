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
    firmware_root = Path("/sys/firmware")
    if not firmware_root.is_dir():
        firmware = "Unknown"
    elif (firmware_root / "efi").is_dir():
        firmware = "UEFI"
    else:
        firmware = "Legacy BIOS"

    memory = _memory_gib()
    architecture = platform.machine() or "Unknown"
    observations = [
        "This live preview does not include a disk installer.",
        "Storage devices and partitions were not enumerated.",
        "No disk, partition, filesystem, or boot configuration was changed.",
    ]
    if architecture.lower() not in ("x86_64", "amd64"):
        observations.append(
            "The current preview targets amd64; this architecture needs separate validation."
        )
    if memory is None:
        observations.append("Physical memory could not be read from procfs.")

    blockers = [
        "Read-only target discovery is not implemented; no installation target can be selected.",
        "The installation backend is not implemented.",
    ]
    warnings = []
    if architecture.lower() not in ("x86_64", "amd64"):
        blockers.append("This architecture is not currently supported by the preview image.")
    if firmware == "Unknown":
        warnings.append("Firmware mode could not be determined from sysfs.")
    if memory is None:
        warnings.append(
            "Memory capacity is unknown; no minimum-memory decision can be made."
        )

    return {
        "architecture": architecture,
        "firmware_mode": firmware,
        "memory_gib": memory if memory is not None else "Unknown",
        "plan_status": "preview_only",
        "target_discovery_available": False,
        "selected_target": None,
        "installer_available": False,
        "disk_operations_performed": False,
        "blockers": blockers,
        "warnings": warnings,
        "observations": observations,
    }


def format_installation_status(report: dict[str, object]) -> str:
    """Render a concise, explicit readiness summary for the Welcome UI."""
    line_break = chr(10)
    memory = report["memory_gib"]
    memory_text = f"{memory} GiB" if isinstance(memory, (int, float)) else str(memory)
    blockers = line_break.join(f"- {item}" for item in report["blockers"])
    warnings = line_break.join(f"- {item}" for item in report["warnings"])
    if not warnings:
        warnings = "- None reported"
    observations = line_break.join(f"- {item}" for item in report["observations"])
    lines = [
        "This image is a live preview, not an installer.",
        "",
        f"Architecture: {report['architecture']}",
        f"Firmware mode: {report['firmware_mode']}",
        f"Memory: {memory_text}",
        f"Plan status: {report['plan_status']}",
        "Target discovery: unavailable",
        "Selected target: none",
        "Installer backend: unavailable",
        "",
        "Blockers:",
        blockers,
        "",
        "Warnings:",
        warnings,
        "",
        "Safety observations:",
        observations,
        "",
        "No disks were enumerated or modified. Partitioning, formatting, "
        "bootloader changes, and installation actions are not available.",
    ]
    return line_break.join(lines)


def main() -> int:
    print(json.dumps(collect_installation_preflight(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
