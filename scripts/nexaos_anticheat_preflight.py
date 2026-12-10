#!/usr/bin/env python3
"""Read-only EAC Linux v2 host readiness preflight.

This reports observable prerequisites only. It never changes firmware, kernel
settings, boot entries, services, or files, and it never launches a game.
"""
from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class Check:
    key: str
    label: str
    status: str
    detail: str


def _read(path: Path) -> str | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _secure_boot(root: Path) -> Check:
    directory = root / "sys/firmware/efi/efivars"
    try:
        candidates = sorted(directory.glob("SecureBoot-*"))
    except OSError:
        candidates = []
    for path in candidates:
        try:
            if path.is_symlink() or not path.is_file():
                continue
            payload = path.read_bytes()
        except OSError:
            continue
        if len(payload) < 5:
            continue
        value = payload[4]
        if value == 1:
            return Check("secure_boot", "UEFI Secure Boot", "pass",
                         "Firmware variable reports Secure Boot enabled; accepted-key trust is not verified here.")
        if value == 0:
            return Check("secure_boot", "UEFI Secure Boot", "fail",
                         "Firmware variable reports Secure Boot disabled.")
        return Check("secure_boot", "UEFI Secure Boot", "unknown",
                     f"Firmware returned an unrecognized Secure Boot value: {value}.")
    return Check("secure_boot", "UEFI Secure Boot", "unknown",
                 "Secure Boot state is not readable through efivarfs; firmware state needs manual verification.")


def _tpm(root: Path) -> Check:
    value = _read(root / "sys/class/tpm/tpm0/tpm_version_major")
    if value == "2":
        return Check("tpm2", "TPM 2.0", "pass", "Linux reports TPM major version 2.")
    if value is None:
        return Check("tpm2", "TPM 2.0", "fail", "No readable TPM version 2 device was detected.")
    if value == "1":
        return Check("tpm2", "TPM 2.0", "fail", "The detected TPM reports major version 1.")
    return Check("tpm2", "TPM 2.0", "unknown", f"Unrecognized TPM version value: {value!r}.")


def _iommu(root: Path) -> Check:
    cmdline = _read(root / "proc/cmdline") or ""
    tokens = cmdline.split()
    passthrough = any(
        token == "iommu=pt"
        or token == "iommu.passthrough=1"
        or (
            token.startswith(("intel_iommu=", "amd_iommu="))
            and "pt" in token.partition("=")[2].split(",")
        )
        for token in tokens
    )
    if passthrough:
        return Check("iommu", "IOMMU isolation", "fail",
                     "Kernel command line explicitly requests an IOMMU passthrough mode.")
    groups = root / "sys/kernel/iommu_groups"
    try:
        present = any(path.is_dir() and not path.is_symlink() for path in groups.iterdir())
    except OSError:
        present = False
    if present:
        return Check("iommu", "IOMMU isolation", "pass",
                     "IOMMU groups are exposed and no explicit passthrough option was found; full device policy still needs vendor validation.")
    return Check("iommu", "IOMMU isolation", "fail",
                 "No active IOMMU groups were detected.")


def _lockdown(root: Path) -> Check:
    value = _read(root / "sys/kernel/security/lockdown")
    if value is None:
        return Check("kernel_lockdown", "Kernel Lockdown", "unknown",
                     "The kernel lockdown state is not readable; securityfs may be unavailable.")
    active = re.findall(r"\[([^\]]+)\]", value)
    if "integrity" in active:
        return Check("kernel_lockdown", "Kernel Lockdown", "pass",
                     "Kernel Lockdown integrity mode is active.")
    if "confidentiality" in active:
        return Check("kernel_lockdown", "Kernel Lockdown", "unknown",
                     "Confidentiality mode is active; NexaOS does not assume vendor acceptance without confirmation.")
    if "none" in active or value == "none":
        return Check("kernel_lockdown", "Kernel Lockdown", "fail",
                     "Kernel Lockdown is not enabled.")
    return Check("kernel_lockdown", "Kernel Lockdown", "unknown",
                 f"Unrecognized lockdown state: {value!r}.")


def _kexec(root: Path) -> Check:
    value = _read(root / "proc/sys/kernel/kexec_load_disabled")
    if value == "1":
        return Check("kexec_disabled", "Kexec disabled", "pass",
                     "The kernel reports kexec_load_disabled=1.")
    if value == "0":
        return Check("kexec_disabled", "Kexec disabled", "fail",
                     "Kexec loading is not disabled.")
    return Check("kexec_disabled", "Kexec disabled", "unknown",
                 "The kexec_load_disabled kernel setting is not readable.")


def _bpf_lsm(root: Path) -> Check:
    value = _read(root / "sys/kernel/security/lsm")
    if value is None:
        return Check("bpf_lsm", "BPF LSM", "unknown",
                     "The active Linux Security Module list is not readable.")
    active = {entry.strip() for entry in value.split(",")}
    if "bpf" in active:
        return Check("bpf_lsm", "BPF LSM", "pass",
                     "BPF is listed among the active Linux Security Modules.")
    return Check("bpf_lsm", "BPF LSM", "fail",
                 "BPF is not listed among the active Linux Security Modules.")


def _measured_boot(root: Path) -> Check:
    """Observe a firmware TPM event log, without treating it as attestation."""
    candidates = (
        root / "sys/kernel/security/tpm0/binary_bios_measurements",
        root / "sys/kernel/security/tpm0/ascii_bios_measurements",
    )
    for path in candidates:
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size <= 0:
                continue
        except OSError:
            continue
        return Check(
            "measured_boot",
            "Measured boot event log",
            "unknown",
            "A non-empty TPM firmware event log is exposed. Its PCR values, completeness, "
            "running-kernel measurements, and Epic acceptance still require vendor attestation.",
        )
    return Check(
        "measured_boot",
        "Measured boot event log",
        "unknown",
        "No readable non-empty TPM firmware event log was found at the standard securityfs paths; "
        "firmware/boot-manager measurement support and vendor attestation remain unverified.",
    )


def collect_checks(root: Path = Path("/")) -> tuple[Check, ...]:
    """Inspect a Linux root tree without writing to it or invoking commands."""
    return (
        _secure_boot(root),
        _tpm(root),
        _iommu(root),
        _lockdown(root),
        _kexec(root),
        _bpf_lsm(root),
        _measured_boot(root),
        Check("recognized_signing_key", "Recognized kernel signing key", "unknown",
              "The active kernel and module signing chain must be checked against Epic's current well-known key list."),
    )


def build_report(root: Path = Path("/")) -> dict:
    checks = collect_checks(root)
    if any(check.status == "fail" for check in checks):
        status = "blocked"
    elif any(check.status == "unknown" for check in checks):
        status = "needs_vendor_verification"
    else:
        status = "ready_for_vendor_verification"
    return {
        "profile": "easy_anti_cheat_linux_v2",
        "status": status,
        "launch_authorized": False,
        "read_only": True,
        "checks": [asdict(check) for check in checks],
        "limitations": [
            "This is a local capability preflight, not Epic attestation.",
            "Publisher enablement is title-specific and is not inferred here.",
            "No game, launcher, anti-cheat service, or Windows executable is started.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print the complete report as JSON.")
    parser.add_argument("--root", type=Path, default=Path("/"),
                        help=argparse.SUPPRESS)
    args = parser.parse_args()
    report = build_report(args.root)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"EAC Linux v2 readiness: {report['status'].replace('_', ' ').upper()}")
        for check in report["checks"]:
            print(f"[{check['status'].upper():7}] {check['label']}: {check['detail']}")
        print("No game or anti-cheat process was started.")
    return 0 if report["status"] == "ready_for_vendor_verification" else 1


if __name__ == "__main__":
    raise SystemExit(main())
