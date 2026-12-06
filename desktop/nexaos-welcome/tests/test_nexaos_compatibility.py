from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nexaos_compatibility import detect_compatibility, discover_proton_tools


class CompatibilityDiscoveryTests(unittest.TestCase):
    def test_detects_wine_and_steam_from_system_program_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexaos-compat-bin-") as temporary:
            root = Path(temporary)
            wine, steam, lutris = root / "wine", root / "steam", root / "lutris"
            wine.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            steam.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            lutris.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            wine.chmod(0o755)
            steam.chmod(0o755)
            lutris.chmod(0o755)
            lutris.chmod(0o755)
            snapshot = detect_compatibility(home=root, system_path=str(root))
            self.assertTrue(snapshot.wine.installed)
            self.assertEqual(snapshot.wine.executable, str(wine))
            self.assertTrue(snapshot.steam.installed)
            self.assertEqual(snapshot.steam.executable, str(steam))
            self.assertTrue(snapshot.lutris.installed)
            self.assertEqual(snapshot.lutris.executable, str(lutris))
            self.assertFalse(snapshot.proton.installed)

    def test_discovers_steam_managed_and_custom_proton_tools(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexaos-compat-home-") as temporary:
            home = Path(temporary)
            managed = home / ".steam/root/steamapps/common/Proton 10.0"
            custom = home / ".steam/root/compatibilitytools.d/GE-Proton-Test"
            for directory in (managed, custom):
                directory.mkdir(parents=True)
                entrypoint = directory / "proton"
                entrypoint.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
                entrypoint.chmod(0o755)
                (directory / "toolmanifest.vdf").write_text('"version" "test"\n', encoding="utf-8")
            self.assertEqual(set(discover_proton_tools(home)), {str(managed), str(custom)})

    def test_ignores_incomplete_or_non_executable_proton_directories(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexaos-compat-home-") as temporary:
            home = Path(temporary)
            incomplete = home / ".local/share/Steam/compatibilitytools.d/Incomplete"
            incomplete.mkdir(parents=True)
            (incomplete / "proton").write_text("not executable", encoding="utf-8")
            (incomplete / "toolmanifest.vdf").write_text('"version" "test"\n', encoding="utf-8")
            self.assertEqual(discover_proton_tools(home), ())
            snapshot = detect_compatibility(home=home, system_path=str(home))
            self.assertFalse(snapshot.lutris.installed)


if __name__ == "__main__":
    unittest.main()
