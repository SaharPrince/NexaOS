from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nexaos_anticheat_preflight import build_report, collect_eac_linux_v2_host_readiness


class EacLinuxV2PreflightTests(unittest.TestCase):
    def make_root(self, root: Path, *, secure_boot: int = 1,
                  tpm_version: str = "2", iommu: bool = True,
                  cmdline: str = "quiet",
                  lockdown: str = "none [integrity] confidentiality",
                  kexec: str = "1",
                  lsm: str = "capability,landlock,yama,bpf") -> Path:
        efivars = root / "sys/firmware/efi/efivars"
        efivars.mkdir(parents=True)
        (efivars / "SecureBoot-00000000-0000-0000-0000-000000000000").write_bytes(
            b"\x07\x00\x00\x00" + bytes([secure_boot])
        )
        tpm_dir = root / "sys/class/tpm/tpm0"
        tpm_dir.mkdir(parents=True)
        (tpm_dir / "tpm_version_major").write_text(tpm_version, encoding="utf-8")
        groups = root / "sys/kernel/iommu_groups"
        groups.mkdir(parents=True)
        if iommu:
            (groups / "0/devices/0000:00:02.0").mkdir(parents=True)
        security = root / "sys/kernel/security"
        security.mkdir(parents=True)
        (security / "lockdown").write_text(lockdown, encoding="utf-8")
        (security / "lsm").write_text(lsm, encoding="utf-8")
        tpm_security = security / "tpm0"
        tpm_security.mkdir()
        (tpm_security / "binary_bios_measurements").write_bytes(b"NEXAOS_TEST_TPM_EVENT_LOG")
        proc = root / "proc/sys/kernel"
        proc.mkdir(parents=True)
        (proc / "kexec_load_disabled").write_text(kexec, encoding="utf-8")
        (root / "proc/cmdline").write_text(cmdline, encoding="utf-8")
        return root

    def test_observable_requirements_pass_but_vendor_attestation_stays_unknown(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexaos-eac-preflight-") as temporary:
            report = build_report(self.make_root(Path(temporary)))
            self.assertEqual(report["status"], "needs_vendor_verification")
            self.assertFalse(report["launch_authorized"])
            checks = {item["key"]: item for item in report["checks"]}
            for key in (
                "secure_boot", "tpm2", "iommu_enabled",
                "kernel_lockdown_integrity", "kexec_disabled", "bpf_lsm_active",
            ):
                self.assertEqual(checks[key]["status"], "pass", key)
            self.assertEqual(checks["measured_boot_present"]["status"], "unknown")
            self.assertIn("event log exists", checks["measured_boot_present"]["detail"])
            self.assertEqual(checks["recognized_signing_key"]["status"], "unknown")

    def test_disabled_secure_boot_and_old_tpm_block_readiness(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexaos-eac-preflight-") as temporary:
            report = build_report(self.make_root(
                Path(temporary), secure_boot=0, tpm_version="1"))
            checks = {item["key"]: item for item in report["checks"]}
            self.assertEqual(report["status"], "blocked")
            self.assertEqual(checks["secure_boot"]["status"], "fail")
            self.assertEqual(checks["tpm2"]["status"], "fail")

    def test_iommu_passthrough_is_not_reported_as_ready(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexaos-eac-preflight-") as temporary:
            checks = {item["key"]: item for item in build_report(
                self.make_root(Path(temporary), cmdline="quiet iommu=pt"))["checks"]}
            self.assertEqual(checks["iommu_passthrough_disabled"]["status"], "fail")

    def test_missing_lockdown_kexec_and_bpf_requirements_are_reported(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexaos-eac-preflight-") as temporary:
            report = build_report(self.make_root(
                Path(temporary), lockdown="[none] integrity confidentiality",
                kexec="0", lsm="capability,landlock,yama"))
            checks = {item["key"]: item for item in report["checks"]}
            self.assertEqual(checks["kernel_lockdown_integrity"]["status"], "fail")
            self.assertEqual(checks["kexec_disabled"]["status"], "fail")
            self.assertEqual(checks["bpf_lsm_active"]["status"], "fail")

    def test_missing_tpm_event_log_remains_unknown(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexaos-eac-preflight-") as temporary:
            root = self.make_root(Path(temporary))
            (root / "sys/kernel/security/tpm0/binary_bios_measurements").unlink()
            checks = {item["key"]: item for item in build_report(root)["checks"]}
            self.assertEqual(checks["measured_boot_present"]["status"], "unknown")
            self.assertIn("No readable non-empty", checks["measured_boot_present"]["detail"])

    def test_json_report_is_machine_readable(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexaos-eac-preflight-") as temporary:
            report = build_report(self.make_root(Path(temporary)))
            encoded = json.dumps(report)
            self.assertEqual(json.loads(encoded)["profile"], "easy_anti_cheat_linux_v2")


    def test_host_readiness_matches_every_rust_policy_field(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexaos-eac-preflight-") as temporary:
            host = collect_eac_linux_v2_host_readiness(self.make_root(Path(temporary)))
            self.assertEqual(
                set(host),
                {
                    "secure_boot_enabled",
                    "recognized_signing_key",
                    "kernel_signed_by_recognized_key",
                    "loaded_modules_signed_by_recognized_key",
                    "tpm2_enabled",
                    "measured_boot_present",
                    "iommu_enabled",
                    "iommu_passthrough_disabled",
                    "kernel_lockdown_integrity",
                    "kexec_disabled",
                    "bpf_lsm_active",
                    "systemd_available",
                    "vendor_service_installed",
                },
            )
            self.assertTrue(all(value in {"pass", "fail", "unknown"} for value in host.values()))
            self.assertEqual(host["recognized_signing_key"], "unknown")
            self.assertEqual(host["kernel_signed_by_recognized_key"], "unknown")
            self.assertEqual(host["loaded_modules_signed_by_recognized_key"], "unknown")
            self.assertEqual(host["measured_boot_present"], "unknown")
            self.assertEqual(host["vendor_service_installed"], "unknown")

    def test_report_never_authorizes_game_launch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexaos-eac-preflight-") as temporary:
            report = build_report(self.make_root(Path(temporary)))
            self.assertTrue(report["read_only"])
            self.assertFalse(report["launch_authorized"])
            self.assertIn(
                "Publisher enablement is title-specific and is never inferred from the community catalogue.",
                report["limitations"],
            )


if __name__ == "__main__":
    unittest.main()
