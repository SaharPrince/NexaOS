import unittest
from pathlib import Path
from unittest.mock import call, patch

import nexaos_installation


class InstallationPreflightTests(unittest.TestCase):
    def test_reports_read_only_host_facts(self):
        with patch.object(Path, "is_dir", side_effect=[True, True]) as is_dir, patch.object(
            nexaos_installation, "_memory_gib", return_value=7.75
        ), patch.object(nexaos_installation.platform, "machine", return_value="x86_64"):
            report = nexaos_installation.collect_installation_preflight()

        self.assertEqual(report["architecture"], "x86_64")
        self.assertEqual(report["firmware_mode"], "UEFI")
        self.assertEqual(report["memory_gib"], 7.75)
        self.assertFalse(report["installer_available"])
        self.assertFalse(report["disk_operations_performed"])
        self.assertEqual(is_dir.call_args_list, [
            call(Path("/sys/firmware")),
            call(Path("/sys/firmware/efi")),
        ])

    def test_unknown_memory_and_non_amd64_are_reported_without_failure(self):
        with patch.object(Path, "is_dir", side_effect=[True, False]), patch.object(
            nexaos_installation, "_memory_gib", return_value=None
        ), patch.object(nexaos_installation.platform, "machine", return_value="aarch64"):
            report = nexaos_installation.collect_installation_preflight()

        self.assertEqual(report["architecture"], "aarch64")
        self.assertEqual(report["firmware_mode"], "Legacy BIOS")
        self.assertEqual(report["memory_gib"], "Unknown")
        self.assertTrue(any("targets amd64" in item for item in report["observations"]))
        self.assertTrue(any("memory" in item.lower() for item in report["observations"]))
        self.assertTrue(any("not currently supported" in item for item in report["blockers"]))

    def test_report_never_claims_installer_or_disk_operations(self):
        with patch.object(Path, "is_dir", side_effect=[True, False]), patch.object(
            nexaos_installation, "_memory_gib", return_value=4.0
        ), patch.object(nexaos_installation.platform, "machine", return_value="x86_64"):
            report = nexaos_installation.collect_installation_preflight()

        self.assertIs(report["installer_available"], False)
        self.assertIs(report["disk_operations_performed"], False)

    def test_unknown_sysfs_is_not_misreported_as_legacy_bios(self):
        with patch.object(Path, "is_dir", return_value=False), patch.object(
            nexaos_installation, "_memory_gib", return_value=4.0
        ), patch.object(nexaos_installation.platform, "machine", return_value="x86_64"):
            report = nexaos_installation.collect_installation_preflight()

        self.assertEqual(report["firmware_mode"], "Unknown")
        self.assertTrue(any("Firmware mode" in item for item in report["warnings"]))

    def test_plan_contract_never_selects_or_authorizes_a_target(self):
        with patch.object(Path, "is_dir", side_effect=[True, True]), patch.object(
            nexaos_installation, "_memory_gib", return_value=8.0
        ), patch.object(nexaos_installation.platform, "machine", return_value="x86_64"):
            report = nexaos_installation.collect_installation_preflight()

        self.assertEqual(report["plan_status"], "preview_only")
        self.assertFalse(report["target_discovery_available"])
        self.assertIsNone(report["selected_target"])
        self.assertFalse(report["installer_available"])
        self.assertFalse(report["disk_operations_performed"])
        self.assertEqual(len(report["blockers"]), 2)

    def test_status_formatter_discloses_blockers_and_safety_boundary(self):
        with patch.object(Path, "is_dir", side_effect=[True, True]), patch.object(
            nexaos_installation, "_memory_gib", return_value=8.0
        ), patch.object(nexaos_installation.platform, "machine", return_value="x86_64"):
            report = nexaos_installation.collect_installation_preflight()

        rendered = nexaos_installation.format_installation_status(report)
        self.assertIn("Plan status: preview_only", rendered)
        self.assertIn("Target discovery: unavailable", rendered)
        self.assertIn("Selected target: none", rendered)
        self.assertIn("installation backend is not implemented", rendered.lower())
        self.assertIn("No disks were enumerated or modified", rendered)


if __name__ == "__main__":
    unittest.main()
