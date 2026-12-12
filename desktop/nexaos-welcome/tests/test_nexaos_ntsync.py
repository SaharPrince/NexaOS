from __future__ import annotations

import os
import stat
import unittest
from types import SimpleNamespace

from nexaos_ntsync import NtsyncHostStatus, inspect_ntsync_host


def _fake_stat(mode: int, owner: int = 0):
    return SimpleNamespace(st_mode=mode, st_uid=owner)


def _missing(_path):
    raise FileNotFoundError


class NtsyncHostInspectionTests(unittest.TestCase):
    def test_reports_accessible_kernel_device_without_claiming_runtime_use(self) -> None:
        report = inspect_ntsync_host(
            kernel_release="6.14.0-test",
            config_reader=lambda _release: "CONFIG_NTSYNC=m\n",
            device_lstat=lambda _path: _fake_stat(stat.S_IFCHR | 0o660),
            module_lstat=lambda _path: _fake_stat(stat.S_IFDIR | 0o755),
            device_access=lambda _path, mode: mode == os.R_OK | os.W_OK,
        )
        self.assertEqual(report.state, "available")
        self.assertTrue(report.device_accessible)
        self.assertTrue(report.module_loaded)
        self.assertIn("does not prove", report.detail)

    def test_reports_permission_denied_without_changing_device_permissions(self) -> None:
        report = inspect_ntsync_host(
            kernel_release="6.14.0-test",
            config_reader=lambda _release: "CONFIG_NTSYNC=m\n",
            device_lstat=lambda _path: _fake_stat(stat.S_IFCHR | 0o600),
            module_lstat=lambda _path: _fake_stat(stat.S_IFDIR | 0o755),
            device_access=lambda _path, _mode: False,
        )
        self.assertEqual(report.state, "permission_denied")
        self.assertFalse(report.device_accessible)
        self.assertIn("does not change device permissions", report.detail)

    def test_reports_unloaded_optional_module(self) -> None:
        report = inspect_ntsync_host(
            kernel_release="6.14.0-test",
            config_reader=lambda _release: "CONFIG_NTSYNC=m\n",
            device_lstat=_missing,
            module_lstat=_missing,
        )
        self.assertEqual(report.state, "module_not_loaded")
        self.assertEqual(report.kernel_config, "m")
        self.assertFalse(report.module_loaded)

    def test_reports_kernel_configuration_disabled(self) -> None:
        report = inspect_ntsync_host(
            kernel_release="6.12.0-test",
            config_reader=lambda _release: "# CONFIG_NTSYNC is not set\n",
            device_lstat=_missing,
            module_lstat=_missing,
        )
        self.assertEqual(report.state, "kernel_config_disabled")
        self.assertEqual(report.kernel_config, "n")

    def test_reports_missing_device_when_kernel_support_is_built_in(self) -> None:
        report = inspect_ntsync_host(
            kernel_release="6.14.0-test",
            config_reader=lambda _release: "CONFIG_NTSYNC=y\n",
            device_lstat=_missing,
            module_lstat=lambda _path: _fake_stat(stat.S_IFDIR | 0o755),
        )
        self.assertEqual(report.state, "device_node_missing")
        self.assertEqual(report.kernel_config, "y")

    def test_rejects_symlink_and_non_character_device_nodes(self) -> None:
        for mode in (stat.S_IFLNK | 0o777, stat.S_IFREG | 0o644):
            with self.subTest(mode=mode):
                report = inspect_ntsync_host(
                    kernel_release="6.14.0-test",
                    config_reader=lambda _release: "CONFIG_NTSYNC=y\n",
                    device_lstat=lambda _path: _fake_stat(mode),
                    module_lstat=_missing,
                )
                self.assertEqual(report.state, "invalid_device_node")
                self.assertFalse(report.device_accessible)

    def test_unknown_kernel_configuration_is_not_reported_as_supported(self) -> None:
        report = inspect_ntsync_host(
            kernel_release="unknown",
            config_reader=lambda _release: None,
            device_lstat=_missing,
            module_lstat=_missing,
        )
        self.assertEqual(report.state, "not_detected")
        self.assertFalse(report.device_accessible)
        self.assertEqual(report.status_label, "Not detected")


if __name__ == "__main__":
    unittest.main()
