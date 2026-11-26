import unittest
from pathlib import Path
from unittest.mock import patch

import nexaos_installation


class InstallationPreflightTests(unittest.TestCase):
    def test_reports_read_only_host_facts(self):
        with patch.object(Path, "is_dir", return_value=True) as is_dir, patch.object(
            nexaos_installation, "_memory_gib", return_value=7.75
        ), patch.object(nexaos_installation.platform, "machine", return_value="x86_64"):
            report = nexaos_installation.collect_installation_preflight()

        self.assertEqual(report["architecture"], "x86_64")
        self.assertEqual(report["firmware_mode"], "UEFI")
        self.assertEqual(report["memory_gib"], 7.75)
        self.assertFalse(report["installer_available"])
        self.assertFalse(report["disk_operations_performed"])
        is_dir.assert_called_once_with(Path("/sys/firmware/efi"))

    def test_unknown_memory_and_non_amd64_are_reported_without_failure(self):
        with patch.object(Path, "is_dir", return_value=False), patch.object(
            nexaos_installation, "_memory_gib", return_value=None
        ), patch.object(nexaos_installation.platform, "machine", return_value="aarch64"):
            report = nexaos_installation.collect_installation_preflight()

        self.assertEqual(report["architecture"], "aarch64")
        self.assertEqual(report["firmware_mode"], "Legacy BIOS")
        self.assertEqual(report["memory_gib"], "Unknown")
        self.assertTrue(any("targets amd64" in item for item in report["observations"]))
        self.assertTrue(any("memory" in item.lower() for item in report["observations"]))

    def test_report_never_claims_installer_or_disk_operations(self):
        with patch.object(Path, "is_dir", return_value=False), patch.object(
            nexaos_installation, "_memory_gib", return_value=4.0
        ):
            report = nexaos_installation.collect_installation_preflight()

        self.assertIs(report["installer_available"], False)
        self.assertIs(report["disk_operations_performed"], False)


if __name__ == "__main__":
    unittest.main()
