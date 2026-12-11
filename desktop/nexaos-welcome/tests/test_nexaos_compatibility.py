from __future__ import annotations

import unittest
from types import SimpleNamespace

from PyQt6.QtWidgets import QApplication

from nexaos_compatibility import CompatibilityDialog, detect_compatibility
from nexaos_runtime_manager import (
    REQUIRED_PACKAGES,
    RuntimeProvisionError,
    UpstreamRuntimeComponents,
)
from nexaos_ntsync import NtsyncHostStatus

from nexaos_windows_vm import WindowsVmHostStatus


class FakeRuntimeManager:
    def __init__(
        self,
        *,
        installed: tuple[str, ...] = REQUIRED_PACKAGES,
        missing: tuple[str, ...] = (),
        components: UpstreamRuntimeComponents | None = None,
        error: Exception | None = None,
    ) -> None:
        self.installed = installed
        self.missing = missing
        self.components = components or UpstreamRuntimeComponents(
            "10.4.1", "3.2", "1.4.4-1"
        )
        self.error = error
        self.inspect_calls = 0
        self.component_calls = 0

    def inspect(self):
        self.inspect_calls += 1
        if self.error is not None:
            raise self.error
        return SimpleNamespace(installed=self.installed, missing=self.missing)

    def inspect_upstream_components(self):
        self.component_calls += 1
        return self.components


class CompatibilityStatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_detects_one_integrated_runtime_stack(self) -> None:
        manager = FakeRuntimeManager()
        snapshot = detect_compatibility(manager)

        self.assertTrue(snapshot.core_ready)
        self.assertTrue(snapshot.wine_available)
        self.assertTrue(snapshot.dxvk_available)
        self.assertEqual(snapshot.wine_mono_version, "10.4.1")
        self.assertEqual(snapshot.vkd3d_proton_version, "3.2")
        self.assertEqual(snapshot.umu_version, "1.4.4-1")
        self.assertEqual(manager.inspect_calls, 1)
        self.assertEqual(manager.component_calls, 1)

    def test_missing_core_packages_and_unstaged_optional_components_are_reported(self) -> None:
        missing = ("wine32:i386", "dxvk-wine32:i386")
        installed = tuple(package for package in REQUIRED_PACKAGES if package not in missing)
        manager = FakeRuntimeManager(
            installed=installed,
            missing=missing,
            components=UpstreamRuntimeComponents(None, None, None),
        )
        snapshot = detect_compatibility(manager)

        self.assertFalse(snapshot.core_ready)
        self.assertFalse(snapshot.wine_available)
        self.assertFalse(snapshot.dxvk_available)
        self.assertEqual(snapshot.missing_packages, missing)
        self.assertIsNone(snapshot.wine_mono_version)
        self.assertIsNone(snapshot.vkd3d_proton_version)
        self.assertIsNone(snapshot.umu_version)

    def test_dialog_shows_component_status_without_separate_launcher_controls(self) -> None:
        ntsync = NtsyncHostStatus(
            "available", "6.14.0-test", "m", True, True,
            "Device is present but active Wine/Proton use is not confirmed.",
        )
        vm_status = WindowsVmHostStatus(
            "host_ready_guest_not_configured", (), True, True, True, True, True,
            8 * 1024**3, 40 * 1024**3, 8,
            "Host checks passed; no guest bridge has been configured.",
        )
        dialog = CompatibilityDialog(
            runtime_manager=FakeRuntimeManager(),
            ntsync_detector=lambda: ntsync,
            vm_detector=lambda: vm_status,
        )

        self.assertEqual(dialog.windowTitle(), "NexaCompat Runtime")
        self.assertIn("Core runtime: Ready", dialog.core_label.text())
        self.assertIn("Wine x86/x64: Available", dialog.wine_label.text())
        self.assertIn("DXVK/Vulkan packages: Installed", dialog.dxvk_label.text())
        self.assertIn("Verified 10.4.1", dialog.mono_label.text())
        self.assertIn("Verified staged payload 3.2", dialog.vkd3d_label.text())
        self.assertIn("Verified package 1.4.4-1", dialog.umu_label.text())
        self.assertIn("Available to the current user", dialog.ntsync_label.text())
        self.assertIn("Host ready; Windows guest bridge not configured", dialog.windows_vm_label.text())
        self.assertIn("not confirmed", dialog.detail_label.text())
        self.assertFalse(hasattr(dialog, "open_steam_button"))
        self.assertFalse(hasattr(dialog, "open_lutris_button"))
        self.assertTrue(dialog.refresh_button.isEnabled())
        dialog.close()

    def test_dialog_displays_runtime_inspection_failure(self) -> None:
        dialog = CompatibilityDialog(
            runtime_manager=FakeRuntimeManager(error=RuntimeProvisionError("dpkg unavailable"))
        )
        self.assertIn("Status unavailable", dialog.core_label.text())
        self.assertIn("NTSYNC kernel interface: Status unavailable", dialog.ntsync_label.text())
        self.assertIn("Windows VM host preflight: Status unavailable", dialog.windows_vm_label.text())
        self.assertIn("dpkg unavailable", dialog.detail_label.text())
        self.assertTrue(dialog.refresh_button.isEnabled())
        dialog.close()


if __name__ == "__main__":
    unittest.main()
