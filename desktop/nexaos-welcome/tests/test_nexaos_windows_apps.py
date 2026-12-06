from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from nexaos_prefix_manager import WinePrefix
from nexaos_windows_apps import (
    WindowsAppError,
    WindowsAppRegistry,
    WindowsAppRunner,
)


class WindowsAppRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="nexaos-windows-apps-")
        self.root = Path(self.temporary.name) / "registry"
        self.exe = Path(self.temporary.name) / "sample-app.exe"
        self.exe.write_bytes(b"fixture PE payload")
        self.registry = WindowsAppRegistry(self.root)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_add_and_reload_application_registration(self) -> None:
        app = self.registry.add_application("Sample Editor", self.exe, "desktop-apps", "win64")
        self.assertEqual(app.name, "Sample Editor")
        self.assertEqual(app.executable, str(self.exe))
        self.assertEqual(app.prefix_name, "desktop-apps")
        self.assertEqual(app.architecture, "win64")
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.root / "applications.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.registry.get_application(app.app_id), app)
        self.assertEqual(self.registry.list_applications(), (app,))

    def test_rejects_duplicate_application_for_same_prefix(self) -> None:
        self.registry.add_application("Sample Editor", self.exe, "desktop-apps", "win64")
        with self.assertRaisesRegex(WindowsAppError, "already registered"):
            self.registry.add_application("Second shortcut", self.exe, "desktop-apps", "win64")

    def test_allows_same_executable_in_a_separate_prefix(self) -> None:
        first = self.registry.add_application("Editor Work", self.exe, "work", "win64")
        second = self.registry.add_application("Editor Test", self.exe, "test", "win64")
        self.assertNotEqual(first.app_id, second.app_id)
        self.assertEqual(len(self.registry.list_applications()), 2)

    def test_remove_deletes_only_the_shortcut(self) -> None:
        app = self.registry.add_application("Sample Editor", self.exe, "desktop-apps", "win64")
        self.registry.remove_application(app.app_id)
        self.assertEqual(self.registry.list_applications(), ())
        self.assertTrue(self.exe.is_file())

    def test_rejects_relative_missing_symlink_and_unsupported_files(self) -> None:
        with self.assertRaises(WindowsAppError):
            self.registry.add_application("Relative", Path("sample-app.exe"), "desktop-apps", "win64")
        with self.assertRaises(WindowsAppError):
            self.registry.add_application("Missing", self.exe.with_name("missing.exe"), "desktop-apps", "win64")
        link = Path(self.temporary.name) / "linked.exe"
        link.symlink_to(self.exe)
        with self.assertRaises(WindowsAppError):
            self.registry.add_application("Linked", link, "desktop-apps", "win64")
        unsupported = Path(self.temporary.name) / "notes.txt"
        unsupported.write_text("not an executable", encoding="utf-8")
        with self.assertRaises(WindowsAppError):
            self.registry.add_application("Text file", unsupported, "desktop-apps", "win64")

    def test_rejects_invalid_names_prefixes_and_architectures(self) -> None:
        for name in ("", ".", "../outside", "bad/name", "x" * 65, "\\ninvalid"):
            with self.subTest(name=name), self.assertRaises(WindowsAppError):
                self.registry.add_application(name, self.exe, "desktop-apps", "win64")
        with self.assertRaises(WindowsAppError):
            self.registry.add_application("Bad prefix", self.exe, "../outside", "win64")
        with self.assertRaises(WindowsAppError):
            self.registry.add_application("Bad architecture", self.exe, "desktop-apps", "arm64")

    def test_rejects_symlinked_registry_root_and_database(self) -> None:
        external = Path(self.temporary.name) / "external"
        external.mkdir(mode=0o700)
        linked_root = Path(self.temporary.name) / "linked-root"
        linked_root.symlink_to(external, target_is_directory=True)
        with self.assertRaises(WindowsAppError):
            WindowsAppRegistry(linked_root).add_application(
                "Sample", self.exe, "desktop-apps", "win64"
            )

        self.root.mkdir(mode=0o700)
        linked_db = self.root / "applications.json"
        linked_db.symlink_to(external / "data.json")
        with self.assertRaises(WindowsAppError):
            self.registry.list_applications()

    def test_rejects_registry_with_unsafe_permissions(self) -> None:
        self.root.mkdir(mode=0o700)
        database = self.root / "applications.json"
        database.write_text("[]", encoding="utf-8")
        database.chmod(0o644)
        with self.assertRaises(WindowsAppError):
            self.registry.list_applications()

    def test_rejects_malformed_registry_data(self) -> None:
        self.root.mkdir(mode=0o700)
        (self.root / "applications.json").write_text("{bad json", encoding="utf-8")
        (self.root / "applications.json").chmod(0o600)
        with self.assertRaises(WindowsAppError):
            self.registry.list_applications()


class WindowsAppRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="nexaos-windows-runner-")
        self.root = Path(self.temporary.name)
        self.prefix_path = self.root / "prefix"
        self.prefix_path.mkdir(mode=0o700)
        self.app_path = self.root / "sample-app.exe"
        self.app_path.write_bytes(b"fixture PE payload")
        self.msi_path = self.root / "sample-installer.msi"
        self.msi_path.write_bytes(b"fixture MSI payload")
        self.wine = self.root / "wine"
        self.winetricks = self.root / "winetricks"
        self.wine.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        self.winetricks.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        self.wine.chmod(0o700)
        self.winetricks.chmod(0o700)
        self.calls: list[tuple[list[str], dict]] = []

        def launcher(command, **kwargs):
            self.calls.append((list(command), kwargs))
            return SimpleNamespace(pid=1234, poll=lambda: None)

        self.runner = WindowsAppRunner(
            self.wine, winetricks_path=self.winetricks, launcher=launcher
        )
        self.prefix = WinePrefix(
            name="desktop-apps",
            architecture="win64",
            state="ready",
            path=self.prefix_path,
            created_at="2026-12-06T00:00:00+00:00",
        )
        self.registry = WindowsAppRegistry(self.root / "registry")
        self.app = self.registry.add_application(
            "Sample Editor", self.app_path, self.prefix.name, self.prefix.architecture
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_builds_direct_wine_command_without_a_shell(self) -> None:
        command = WindowsAppRunner.build_application_command(self.wine, self.app)
        self.assertEqual(command, [str(self.wine), str(self.app_path)])

    def test_builds_msi_and_exe_installer_commands(self) -> None:
        self.assertEqual(
            WindowsAppRunner.build_installer_command(self.wine, self.msi_path),
            [str(self.wine), "msiexec", "/i", str(self.msi_path)],
        )
        self.assertEqual(
            WindowsAppRunner.build_installer_command(self.wine, self.app_path),
            [str(self.wine), str(self.app_path)],
        )
        with self.assertRaises(WindowsAppError):
            WindowsAppRunner.build_installer_command(self.wine, self.root / "archive.zip")

    def test_uses_selected_prefix_and_only_required_desktop_environment(self) -> None:
        session = {
            "DISPLAY": ":77",
            "XAUTHORITY": "/tmp/test-xauthority",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            "LD_PRELOAD": "/tmp/untrusted.so",
            "WINEPREFIX": "/tmp/another-prefix",
            "SECRET_TEST_VALUE": "must-not-be-forwarded",
        }
        with patch.dict(os.environ, session, clear=True):
            environment = self.runner.build_environment(self.prefix)

        self.assertEqual(environment["WINEPREFIX"], str(self.prefix_path))
        self.assertEqual(environment["WINEARCH"], "win64")
        self.assertEqual(environment["WINEDEBUG"], "-all")
        self.assertEqual(environment["DISPLAY"], ":77")
        self.assertEqual(environment["DBUS_SESSION_BUS_ADDRESS"], "unix:path=/run/user/1000/bus")
        self.assertNotIn("LD_PRELOAD", environment)
        self.assertNotIn("SECRET_TEST_VALUE", environment)

    def test_launches_application_with_argument_array_and_private_prefix(self) -> None:
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            process = self.runner.launch_application(self.app, self.prefix)
        self.assertEqual(process.pid, 1234)
        command, options = self.calls[0]
        self.assertEqual(command, [str(self.wine.resolve()), str(self.app_path)])
        self.assertEqual(options["cwd"], str(self.app_path.parent))
        self.assertEqual(options["env"]["WINEPREFIX"], str(self.prefix_path))
        self.assertEqual(options["stdin"], subprocess.DEVNULL)
        self.assertEqual(options["stdout"], subprocess.DEVNULL)
        self.assertEqual(options["stderr"], subprocess.DEVNULL)
        self.assertTrue(options["close_fds"])
        self.assertTrue(options["start_new_session"])

    def test_installs_selected_msi_in_the_chosen_prefix(self) -> None:
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.install_program(self.msi_path, self.prefix)
        command, options = self.calls[0]
        self.assertEqual(command, [str(self.wine.resolve()), "msiexec", "/i", str(self.msi_path)])
        self.assertEqual(options["env"]["WINEPREFIX"], str(self.prefix_path))

    def test_rejects_wrong_prefix_and_not_ready_prefix(self) -> None:
        with self.assertRaisesRegex(WindowsAppError, "different Wine prefix"):
            self.runner.launch_application(
                self.app,
                WinePrefix("other", "win64", "ready", self.prefix_path, self.prefix.created_at),
            )
        with self.assertRaises(WindowsAppError):
            self.runner.launch_application(
                self.app,
                WinePrefix(self.prefix.name, self.prefix.architecture, "failed", self.prefix_path, self.prefix.created_at),
            )
        self.assertEqual(self.calls, [])

    def test_rejects_missing_executable_and_missing_display(self) -> None:
        missing = self.app_path.with_name("missing.exe")
        invalid_app = self.app.__class__(
            self.app.app_id,
            self.app.name,
            str(missing),
            self.app.prefix_name,
            self.app.architecture,
            self.app.created_at,
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaises(WindowsAppError):
                self.runner.launch_application(invalid_app, self.prefix)
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(WindowsAppError, "No graphical desktop"):
                self.runner.launch_application(self.app, self.prefix)
        self.assertEqual(self.calls, [])

    def test_opens_only_the_supported_wine_maintenance_tools(self) -> None:
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.open_wine_tool("uninstaller", self.prefix)
            self.runner.open_wine_tool("winecfg", self.prefix)
        self.assertEqual(self.calls[0][0], [str(self.wine.resolve()), "uninstaller"])
        self.assertEqual(self.calls[1][0], [str(self.wine.resolve()), "winecfg"])
        with self.assertRaises(WindowsAppError):
            self.runner.open_wine_tool("arbitrary-command", self.prefix)

    def test_opens_upstream_winetricks_with_selected_prefix(self) -> None:
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            process = self.runner.open_winetricks(self.prefix)
        self.assertEqual(process.pid, 1234)
        command, options = self.calls[0]
        self.assertEqual(command, [str(self.winetricks.resolve())])
        self.assertEqual(options["env"]["WINEPREFIX"], str(self.prefix_path))
        self.assertEqual(options["env"]["WINEARCH"], "win64")

    def test_winetricks_requires_installed_executable(self) -> None:
        runner = WindowsAppRunner(
            self.wine, winetricks_path=self.root / "missing-winetricks",
            launcher=lambda *_args, **_kwargs: self.fail("missing Winetricks was launched"),
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaises(WindowsAppError):
                runner.open_winetricks(self.prefix)


if __name__ == "__main__":
    unittest.main()
