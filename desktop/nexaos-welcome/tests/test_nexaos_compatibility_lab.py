from __future__ import annotations

import unittest

from PyQt6.QtWidgets import QApplication

from nexaos_compatibility_lab import CompatibilityTestLabDialog, RUNNER_PATH


class CompatibilityTestLabDialogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_lab_exposes_only_the_owned_suite_and_fixed_runner(self) -> None:
        dialog = CompatibilityTestLabDialog()
        self.assertEqual(dialog.windowTitle(), "NexaOS Compatibility Test Lab")
        self.assertEqual(dialog.runner_path, RUNNER_PATH)
        self.assertEqual(dialog.run_button.text(), "Run compatibility tests")
        self.assertTrue(dialog.run_button.isEnabled())
        self.assertFalse(dialog.cancel_button.isEnabled())
        self.assertFalse(hasattr(dialog, "executable_picker"))
        self.assertIn("NexaOS-owned", dialog.status_label.text())
        self.assertIn("Direct3D 8", dialog.scope_label.text())
        self.assertIn("Direct3D 9", dialog.scope_label.text())
        self.assertIn("Direct3D 11", dialog.scope_label.text())
        self.assertIn("HLSL off-screen shader rendering", dialog.scope_label.text())
        self.assertIn("Direct3D 12", dialog.scope_label.text())
        self.assertIn("VKD3D-Proton 3.2", dialog.scope_label.text())
        self.assertIn("Vulkan 1.3 features", dialog.scope_label.text())
        self.assertIn("MSI install/repair/uninstall", dialog.scope_label.text())
        self.assertIn("WinSock 2.2 loopback TCP", dialog.scope_label.text())
        self.assertIn(".NET Framework", dialog.scope_label.text())
        self.assertIn("DXVK", dialog.scope_label.text())
        self.assertIn("Vulkan 1.3+", dialog.scope_label.text())
        self.assertIn("Direct3D 9/10 rendering", dialog.scope_label.text())
        self.assertIn("WinMM audio-device discovery", dialog.scope_label.text())
        self.assertIn("OLE Automation", dialog.scope_label.text())
        self.assertIn("dynamic LoadLibraryW/GetProcAddress", dialog.scope_label.text())
        self.assertIn("Audio playback is not tested", dialog.scope_label.text())
        self.assertIn("no external EXE or MSI files", dialog.scope_label.text())
        dialog.close()

    def test_default_runner_is_a_fixed_system_helper(self) -> None:
        dialog = CompatibilityTestLabDialog()
        self.assertEqual(
            dialog.runner_path,
            "/usr/lib/nexaos/nexaos-compatibility-test-runner",
        )
        dialog.close()


if __name__ == "__main__":
    unittest.main()
