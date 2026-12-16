#!/usr/bin/env python3
"""Read-only EAC Linux v2 host readiness discovery for the NexaOS desktop.

This module reports local observations only. It cannot attest the machine to
Epic, verify recognized signing keys, or establish publisher enablement.
"""
from __future__ import annotations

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
            return Check(
                "secure_boot", "UEFI Secure Boot", "pass",
                "Firmware reports Secure Boot enabled; recognized-key trust is a separate check.",
            )
        if value == 0:
            return Check("secure_boot", "UEFI Secure Boot", "fail",
                         "Firmware reports Secure Boot disabled.")
        return Check("secure_boot", "UEFI Secure Boot", "unknown",
                     f"Firmware returned an unrecognized Secure Boot value: {value}.")
    return Check("secure_boot", "UEFI Secure Boot", "unknown",
                 "Secure Boot state is not readable through efivarfs.")


def _tpm(root: Path) -> Check:
    value = _read(root / "sys/class/tpm/tpm0/tpm_version_major")
    if value == "2":
        return Check("tpm2", "TPM 2.0", "pass", "Linux reports TPM major version 2.")
    if value is None:
        return Check("tpm2", "TPM 2.0", "fail", "No readable TPM 2.0 device was detected.")
    if value == "1":
        return Check("tpm2", "TPM 2.0", "fail", "The detected TPM reports major version 1.")
    return Check("tpm2", "TPM 2.0", "unknown", f"Unrecognized TPM version value: {value!r}.")


def _iommu(root: Path) -> tuple[Check, Check]:
    cmdline = _read(root / "proc/cmdline")
    tokens = (cmdline or "").split()
    passthrough = any(
        token in {"iommu=pt", "iommu.passthrough=1"}
        or (
            token.startswith(("intel_iommu=", "amd_iommu="))
            and "pt" in token.partition("=")[2].split(",")
        )
        for token in tokens
    )
    groups = root / "sys/kernel/iommu_groups"
    try:
        present = any(path.is_dir() and not path.is_symlink() for path in groups.iterdir())
    except OSError:
        present = False

    iommu = Check(
        "iommu_enabled", "IOMMU enabled",
        "pass" if present else "fail",
        "Linux exposes IOMMU device groups." if present else "No active IOMMU groups were detected.",
    )
    if passthrough:
        isolation = Check(
            "iommu_passthrough_disabled", "IOMMU passthrough disabled", "fail",
            "The kernel command line explicitly requests an IOMMU passthrough mode.",
        )
    elif present and cmdline is not None:
        isolation = Check(
            "iommu_passthrough_disabled", "IOMMU passthrough disabled", "pass",
            "IOMMU groups are present and no explicit passthrough option was found.",
        )
    else:
        isolation = Check(
            "iommu_passthrough_disabled", "IOMMU passthrough disabled", "unknown",
            "The active IOMMU groups or kernel command line could not be verified.",
        )
    return iommu, isolation


def _lockdown(root: Path) -> Check:
    value = _read(root / "sys/kernel/security/lockdown")
    if value is None:
        return Check("kernel_lockdown_integrity", "Kernel Lockdown integrity",
                     "unknown", "Kernel lockdown state is not readable.")
    active = re.findall(r"\[([^\]]+)\]", value)
    if "integrity" in active:
        return Check("kernel_lockdown_integrity", "Kernel Lockdown integrity",
                     "pass", "Kernel Lockdown integrity mode is active.")
    if "confidentiality" in active:
        return Check("kernel_lockdown_integrity", "Kernel Lockdown integrity",
                     "unknown", "Confidentiality mode is active; integrity mode is not confirmed.")
    if "none" in active or value == "none":
        return Check("kernel_lockdown_integrity", "Kernel Lockdown integrity",
                     "fail", "Kernel Lockdown is not enabled.")
    return Check("kernel_lockdown_integrity", "Kernel Lockdown integrity",
                 "unknown", f"Unrecognized lockdown state: {value!r}.")


def _kexec(root: Path) -> Check:
    value = _read(root / "proc/sys/kernel/kexec_load_disabled")
    if value == "1":
        return Check("kexec_disabled", "Kexec disabled", "pass",
                     "The kernel reports kexec_load_disabled=1.")
    if value == "0":
        return Check("kexec_disabled", "Kexec disabled", "fail",
                     "Kexec loading is not disabled.")
    return Check("kexec_disabled", "Kexec disabled", "unknown",
                 "The kexec_load_disabled setting is not readable.")


def _bpf_lsm(root: Path) -> Check:
    value = _read(root / "sys/kernel/security/lsm")
    if value is None:
        return Check("bpf_lsm_active", "BPF LSM active", "unknown",
                     "The active Linux Security Module list is not readable.")
    active = {entry.strip() for entry in value.split(",")}
    if "bpf" in active:
        return Check("bpf_lsm_active", "BPF LSM active", "pass",
                     "BPF is listed among the active Linux Security Modules.")
    return Check("bpf_lsm_active", "BPF LSM active", "fail",
                 "BPF is not listed among the active Linux Security Modules.")


def _measured_boot(root: Path) -> Check:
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
            "measured_boot_present", "Measured boot", "unknown",
            "A TPM event log exists, but its PCR contents, completeness, and attestation are not validated.",
        )
    return Check(
        "measured_boot_present", "Measured boot", "unknown",
        "No readable non-empty TPM event log was found; measured boot remains unverified.",
    )


def _systemd(root: Path) -> Check:
    init = _read(root / "proc/1/comm")
    runtime = root / "run/systemd/system"
    try:
        runtime_present = runtime.is_dir() and not runtime.is_symlink()
    except OSError:
        runtime_present = False
    if init == "systemd" and runtime_present:
        return Check("systemd_available", "systemd available", "pass",
                     "PID 1 is systemd and its runtime directory is present.")
    if init and init != "systemd":
        return Check("systemd_available", "systemd available", "fail",
                     f"PID 1 is {init!r}, not systemd.")
    return Check("systemd_available", "systemd available", "unknown",
                 "systemd could not be confirmed from PID 1 and its runtime directory.")


def collect_checks(root: Path = Path("/")) -> tuple[Check, ...]:
    """Inspect a Linux root tree without writing to it or invoking commands."""
    iommu, isolation = _iommu(root)
    return (
        _secure_boot(root),
        _tpm(root),
        iommu,
        isolation,
        _lockdown(root),
        _kexec(root),
        _bpf_lsm(root),
        _measured_boot(root),
        Check(
            "recognized_signing_key", "Epic-recognized signing key", "unknown",
            "The active boot chain and module-signing certificates must be matched against Epic's current well-known key list.",
        ),
        Check(
            "kernel_signed_by_recognized_key", "Running kernel signed by a recognized key", "unknown",
            "The running kernel signature must be verified against Epic's well-known key list; Secure Boot alone does not prove this.",
        ),
        Check(
            "loaded_modules_signed_by_recognized_key", "Loaded kernel modules signed by recognized keys", "unknown",
            "Every loaded kernel module, including out-of-tree drivers, must be checked against the required signing chain.",
        ),
        _systemd(root),
        Check(
            "vendor_service_installed", "EAC vendor service", "unknown",
            "The vendor service is verified through the official game setup; NexaOS does not install a substitute.",
        ),
    )


def collect_eac_linux_v2_host_readiness(root: Path = Path("/")) -> dict[str, str]:
    """Return the exact schema consumed by the Rust NexaCompat policy engine."""
    values = {item.key: item.status for item in collect_checks(root)}
    return {
        "secure_boot_enabled": values["secure_boot"],
        "recognized_signing_key": values["recognized_signing_key"],
        "kernel_signed_by_recognized_key": values["kernel_signed_by_recognized_key"],
        "loaded_modules_signed_by_recognized_key": values["loaded_modules_signed_by_recognized_key"],
        "tpm2_enabled": values["tpm2"],
        "measured_boot_present": values["measured_boot_present"],
        "iommu_enabled": values["iommu_enabled"],
        "iommu_passthrough_disabled": values["iommu_passthrough_disabled"],
        "kernel_lockdown_integrity": values["kernel_lockdown_integrity"],
        "kexec_disabled": values["kexec_disabled"],
        "bpf_lsm_active": values["bpf_lsm_active"],
        "systemd_available": values["systemd_available"],
        "vendor_service_installed": values["vendor_service_installed"],
    }


def build_report(root: Path = Path("/")) -> dict:
    checks = collect_checks(root)
    if any(item.status == "fail" for item in checks):
        status = "blocked"
    elif any(item.status == "unknown" for item in checks):
        status = "needs_vendor_verification"
    else:
        status = "ready_for_vendor_verification"
    return {
        "profile": "easy_anti_cheat_linux_v2",
        "status": status,
        "launch_authorized": False,
        "read_only": True,
        "host_readiness": collect_eac_linux_v2_host_readiness(root),
        "checks": [asdict(item) for item in checks],
        "limitations": [
            "This is local capability discovery, not Epic attestation.",
            "Recognized signing-key and measured-boot verification require vendor-trusted evidence.",
            "Publisher enablement is title-specific and is never inferred from the community catalogue.",
            "The EAC vendor service is installed/managed through the official game flow, not replaced by NexaOS.",
            "No game, anti-cheat process, firmware setting, kernel setting, or boot entry is changed.",
        ],
    }


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print the complete report as JSON.")
    parser.add_argument("--root", type=Path, default=Path("/"), help=argparse.SUPPRESS)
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
