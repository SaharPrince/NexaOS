from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from nexaos_prefix_manager import WinePrefix
from nexaos_app_inspector import (
    ApiFamilyRequirement,
    PeInspectionError,
    WindowsExecutableHints,
)
from nexaos_windows_apps import (
    WindowsApp,
    WindowsAppAutoSetup,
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


    def test_registry_persists_anti_cheat_profile_and_defaults_legacy_records_to_unknown(self) -> None:
        app = self.registry.add_application(
            "Protected Game", self.exe, "desktop-apps", "win64",
            anti_cheat="easy_anti_cheat_linux_v2",
        )
        loaded = self.registry.get_application(app.app_id)
        self.assertEqual(loaded.anti_cheat, "easy_anti_cheat_linux_v2")

        database = self.root / "applications.json"
        records = json.loads(database.read_text(encoding="utf-8"))
        records[0].pop("anti_cheat")
        database.write_text(json.dumps(records), encoding="utf-8")
        database.chmod(0o600)
        legacy = self.registry.get_application(app.app_id)
        self.assertEqual(legacy.anti_cheat, "unknown")

    def test_registry_rejects_unknown_and_self_asserted_publisher_profiles(self) -> None:
        with self.assertRaisesRegex(WindowsAppError, "anti-cheat"):
            self.registry.add_application(
                "Bad Profile", self.exe, "desktop-apps", "win64",
                anti_cheat="execute_anything",
            )
        with self.assertRaisesRegex(WindowsAppError, "trusted, version-scoped"):
            self.registry.add_application(
                "Publisher self-assertion", self.exe, "desktop-apps", "win64",
                anti_cheat="user_mode_linux_module_enabled",
            )

    def test_registry_can_update_per_game_anti_cheat_profile(self) -> None:
        app = self.registry.add_application(
            "Protected Game", self.exe, "desktop-apps", "win64",
            anti_cheat="unknown",
            umu_game_id="umu-12345",
            umu_store="egs",
            umu_codename="ExampleApp",
            umu_database_revision="8c0ebce8531110dfd06720d1f20214a41df66a8a",
        )
        with self.assertRaisesRegex(WindowsAppError, "trusted, version-scoped"):
            self.registry.update_anti_cheat_profile(
                app.app_id, "user_mode_linux_module_enabled"
            )
        updated = self.registry.update_anti_cheat_profile(
            app.app_id, "publisher_enablement_required"
        )
        self.assertEqual(updated.anti_cheat, "publisher_enablement_required")
        self.assertEqual(updated.umu_game_id, "umu-12345")
        persisted = self.registry.get_application(app.app_id)
        self.assertEqual(persisted.anti_cheat, "publisher_enablement_required")
        self.assertEqual(persisted.umu_store, "egs")
        self.assertEqual(persisted.umu_codename, "ExampleApp")

    def test_registry_can_set_and_clear_database_backed_umu_game_profile(self) -> None:
        app = self.registry.add_application(
            "Example Game", self.exe, "desktop-apps", "win64"
        )
        updated = self.registry.update_umu_game_profile(
            app.app_id,
            "umu-12345",
            "egs",
            "ExampleApp",
            "8c0ebce8531110dfd06720d1f20214a41df66a8a",
        )
        self.assertEqual(updated.umu_game_id, "umu-12345")
        self.assertEqual(updated.umu_store, "egs")
        loaded = self.registry.get_application(app.app_id)
        self.assertEqual(loaded.umu_game_id, "umu-12345")
        self.assertEqual(loaded.umu_database_revision, "8c0ebce8531110dfd06720d1f20214a41df66a8a")

        cleared = self.registry.update_umu_game_profile(
            app.app_id, None, None, None, None
        )
        self.assertIsNone(cleared.umu_game_id)
        self.assertIsNone(self.registry.get_application(app.app_id).umu_store)

    def test_registry_rejects_partial_or_untrusted_umu_metadata(self) -> None:
        app = self.registry.add_application(
            "Example Game", self.exe, "desktop-apps", "win64"
        )
        invalid = (
            ("umu-12345", None, "ExampleApp", "8c0ebce8531110dfd06720d1f20214a41df66a8a"),
            ("../../bad", "egs", "ExampleApp", "8c0ebce8531110dfd06720d1f20214a41df66a8a"),
            ("umu-12345", "unknown", "ExampleApp", "8c0ebce8531110dfd06720d1f20214a41df66a8a"),
            ("umu-12345", "egs", "../outside", "8c0ebce8531110dfd06720d1f20214a41df66a8a"),
            ("umu-12345", "egs", "ExampleApp", "not-a-commit"),
        )
        for values in invalid:
            with self.subTest(values=values), self.assertRaises(WindowsAppError):
                self.registry.update_umu_game_profile(app.app_id, *values)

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


class FakeRuntimeManager:
    def __init__(
        self,
        error: Exception | None = None,
        umu_executable: Path | None = None,
    ) -> None:
        self.error = error
        self.umu_executable = umu_executable
        self.proton_runtime: Path | None = None
        self.calls = 0

    def verified_umu_executable(self) -> Path | None:
        return self.umu_executable

    def verified_proton_runtime(self) -> Path | None:
        return self.proton_runtime

    def verified_bubblewrap_executable(self) -> Path | None:
        return None

    def ensure_all_components_ready(self):
        self.calls += 1
        if self.error is not None:
            raise self.error
        return SimpleNamespace(
            wine_mono_version="10.4.1",
            vkd3d_proton_version="3.2",
            umu_version="1.4.4-1",
        )


class FakeCompatibilityClient:
    def __init__(self, *, status: str = "ready", backend: str | None = "wine",
                 launch_permitted: bool = True, wine_executable: Path | None = None) -> None:
        self.status = status
        self.backend = backend
        self.launch_permitted = launch_permitted
        self.wine_executable = wine_executable
        self.calls: list[Path] = []
        self.graphics_calls: list[str] = []
        self.anti_cheat_calls: list[str] = []
        self.runtime_profiles: list[object] = []
        self.runtime_managers: list[object] = []

    def plan_windows_workload(
        self,
        *,
        anti_cheat: str,
        graphics: str = "none",
        runtime_profile=None,
        runtime_manager=None,
    ):
        self.asserted_anti_cheat = anti_cheat
        self.anti_cheat_calls.append(anti_cheat)
        self.graphics_calls.append(graphics)
        self.runtime_profiles.append(runtime_profile)
        self.runtime_managers.append(runtime_manager)
        if self.wine_executable is not None:
            self.calls.append(self.wine_executable)
        return SimpleNamespace(
            status=self.status,
            backend=self.backend,
            graphics=graphics,
            launch_permitted=self.launch_permitted,
            wow64=True,
        )


class FakeAppInspector:
    def __init__(self, hints=None, error: Exception | None = None) -> None:
        self.hints = hints or WindowsExecutableHints(
            architecture="x64",
            graphics_requirement="none",
            imported_libraries=(),
        )
        self.error = error
        self.paths: list[Path] = []
        self.assessment_calls: list[tuple[Path, Path, str]] = []
        self.assessment = SimpleNamespace(
            status="not_managed",
            summary="No managed runtime requirement was detected.",
        )
        self.native_assessment = SimpleNamespace(
            status="not_detected",
            summary="No supported Visual C++ runtime imports were detected.",
        )
        self.native_assessment_calls: list[tuple[Path, Path, str]] = []

    def inspect(self, executable: Path):
        self.paths.append(Path(executable))
        if self.error is not None:
            raise self.error
        return self.hints

    def assess_runtime_requirements(
        self,
        executable: Path,
        prefix_path: Path,
        hints: WindowsExecutableHints,
        prefix_architecture: str,
    ):
        self.assessment_calls.append(
            (Path(executable), Path(prefix_path), prefix_architecture)
        )
        return self.assessment

    def assess_native_runtime_requirements(
        self,
        executable: Path,
        prefix_path: Path,
        hints: WindowsExecutableHints,
        prefix_architecture: str,
    ):
        self.native_assessment_calls.append(
            (Path(executable), Path(prefix_path), prefix_architecture)
        )
        return self.native_assessment


class WindowsAppRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="nexaos-windows-runner-")
        self.root = Path(self.temporary.name)
        self.prefix_root = self.root / "prefixes"
        self.prefix_root.mkdir(mode=0o700)
        self.prefix_path = self.prefix_root / "desktop-apps"
        self.prefix_path.mkdir(mode=0o700)
        self.app_path = self.root / "sample-app.exe"
        self.app_path.write_bytes(b"fixture PE payload")
        self.msi_path = self.root / "sample-installer.msi"
        self.msi_path.write_bytes(b"fixture MSI payload")
        self.wine = self.root / "wine"
        self.umu = self.root / "umu-run"
        self.winetricks = self.root / "winetricks"
        self.wine.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        self.umu.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        self.winetricks.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        self.wine.chmod(0o700)
        self.umu.chmod(0o700)
        self.winetricks.chmod(0o700)
        self.calls: list[tuple[list[str], dict]] = []
        self.runtime_initializations: list[tuple[list[str], dict]] = []
        self.available_winetricks_verbs = {
            "gdiplus", "msxml3", "msxml4", "msxml6",
            "xmllite", "riched20", "msftedit", "msls31", "vb6run",
            "vcrun6sp6", "vcrun2003",
            "vcrun2022", "vcrun2013", "dotnet48",
            "dotnetcore2", "dotnetcore3", "dotnet6", "dotnet7", "dotnet8",
            "dotnet9", "dotnet10", "dotnetcoredesktop3",
            "dotnetdesktop6", "dotnetdesktop7", "dotnetdesktop8",
            "dotnetdesktop9", "dotnetdesktop10",
            "d3dx9", "d3dx10_43", "d3dx11_43", "d3dcompiler_42",
            "d3dcompiler_43", "d3dcompiler_46", "d3dcompiler_47",
            "dinput8", "xinput", "xact", "xact_x64", "xaudio29",
        }
        self.winetricks_catalog_returncode = 0

        def launcher(command, **kwargs):
            self.calls.append((list(command), kwargs))
            return SimpleNamespace(pid=1234, poll=lambda: None)

        def runtime_initializer(command, **kwargs):
            self.runtime_initializations.append((list(command), kwargs))
            if command and command[-1] == "list-all":
                output = "\n".join(
                    f"{verb} test fixture" for verb in sorted(self.available_winetricks_verbs)
                )
                return SimpleNamespace(
                    returncode=self.winetricks_catalog_returncode,
                    stdout=output,
                    stderr="",
                )
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        self.compatibility_client = FakeCompatibilityClient(
            wine_executable=self.wine.resolve()
        )
        self.runtime_manager = FakeRuntimeManager(umu_executable=self.umu.resolve())
        self.app_inspector = FakeAppInspector()
        self.runner = WindowsAppRunner(
            self.wine,
            winetricks_path=self.winetricks,
            launcher=launcher,
            compatibility_client=self.compatibility_client,
            runtime_manager=self.runtime_manager,
            app_inspector=self.app_inspector,
            runtime_initializer=runtime_initializer,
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
            "Sample Editor",
            self.app_path,
            self.prefix.name,
            self.prefix.architecture,
            anti_cheat="not_required",
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _write_vkd3d_prefix_fixture(self) -> None:
        marker = {
            "format": 1,
            "managed_by": "NexaOS",
            "name": self.prefix.name,
            "architecture": "win64",
            "state": "ready",
            "created_at": self.prefix.created_at,
            "graphics": {
                "direct3d9_to11": "dxvk",
                "direct3d12": "vkd3d-proton-3.2",
            },
        }
        marker_path = self.prefix_path / ".nexaos-prefix.json"
        marker_path.write_text(json.dumps(marker), encoding="utf-8")
        marker_path.chmod(0o600)
        for relative_directory in ("drive_c/windows/system32", "drive_c/windows/syswow64"):
            directory = self.prefix_path / relative_directory
            directory.mkdir(parents=True, exist_ok=True)
            for name in ("dxgi.dll", "d3d12.dll", "d3d12core.dll"):
                (directory / name).write_bytes(b"verified runtime fixture")

    def test_profile_launch_uses_the_same_runner_and_private_bubblewrap_prefix(self) -> None:
        profile_root = self.root / "profiles"
        profile_root.mkdir(mode=0o700)
        profile_root.chmod(0o700)
        self.runner.runtime_profile_root = profile_root
        profile_path = profile_root / f"{self.app.app_id}.toml"
        profile_path.write_text(
            f"""schema_version = 1

[app]
id = "{self.app.app_id}"
name = "Sample Editor"
executable = 'C:\\Program Files\\Sample Editor\\app.exe'
arch = "x86_64"
category = "app"
anti_cheat = "none"

[runtime]
preferred = "auto"
wine_version = "11.0"
proton_version = "11.0-3"
wow64 = true
windows_version = "win10"
ntsync_preferred = true

[graphics]
dxvk_version = "3.2.1"
vkd3d_proton_version = "3.2"
prefer_vulkan_1_3 = true
low_igpu_fallback = "disabled"
software_fallback = "wined3d"

[dependencies]
wine_mono = false
vc_redist = []
fonts = []

[isolation]
prefix_mode = "per_app"
use_bubblewrap = true
strict_sha256 = true
""",
            encoding="utf-8",
        )
        profile_path.chmod(0o600)

        bubblewrap = self.root / "bwrap"
        bubblewrap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        bubblewrap.chmod(0o700)
        self.runtime_manager.verified_bubblewrap_executable = lambda: bubblewrap

        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            process = self.runner.launch_application(self.app, self.prefix)

        self.assertEqual(process.pid, 1234)
        self.assertEqual(len(self.compatibility_client.runtime_profiles), 1)
        selected_profile = self.compatibility_client.runtime_profiles[0]
        self.assertEqual(selected_profile.app_id, self.app.app_id)
        self.assertEqual(selected_profile.core_policy["preferred"], "auto")
        command, options = self.calls[0]
        self.assertEqual(command[0], str(bubblewrap.resolve()))
        self.assertIn("--ro-bind", command)
        self.assertIn("/", command)
        self.assertIn("--unshare-pid", command)
        self.assertIn(str(self.prefix_path), command)
        self.assertEqual(options["env"]["WINEPREFIX"], str(self.prefix_path))
        self.assertEqual(options["env"]["HOME"], str(self.prefix_path / ".nexa-home"))
        self.assertEqual(options["start_new_session"], True)

    def test_bubblewrap_fails_closed_without_a_verified_system_binary(self) -> None:
        self.runtime_manager.verified_bubblewrap_executable = lambda: None
        with self.assertRaisesRegex(WindowsAppError, "requires a trusted bubblewrap"):
            self.runner._bubblewrap_command(
                [str(self.wine), str(self.app_path)],
                self.prefix_path,
                self.app_path.parent,
                self.runner.build_environment(self.prefix),
            )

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
        self.assertEqual(self.compatibility_client.calls, [self.wine.resolve()])
        self.assertEqual(self.compatibility_client.graphics_calls, ["none"])
        self.assertEqual(self.app_inspector.paths, [self.app_path])
        self.assertEqual(
            self.app_inspector.assessment_calls,
            [(self.app_path, self.prefix_path, "win64")],
        )
        self.assertEqual(
            self.runner.last_runtime_assessment,
            self.app_inspector.assessment,
        )
        self.assertEqual(
            self.app_inspector.native_assessment_calls,
            [(self.app_path, self.prefix_path, "win64")],
        )
        self.assertEqual(
            self.runner.last_native_runtime_assessment,
            self.app_inspector.native_assessment,
        )
        self.assertEqual(self.runtime_manager.calls, 1)


    def test_umu_game_uses_the_pinned_proton_bundle_for_init_and_launch(self) -> None:
        selected = self.registry.update_umu_game_profile(
            self.app.app_id,
            "umu-12345",
            "egs",
            "ExampleApp",
            "8c0ebce8531110dfd06720d1f20214a41df66a8a",
        )
        proton_root = self.root / "verified-proton-11.0-3"
        proton_root.mkdir(mode=0o700)
        self.runtime_manager.proton_runtime = proton_root
        bubblewrap = self.root / "bwrap"
        bubblewrap.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        bubblewrap.chmod(0o700)
        self.runtime_manager.verified_bubblewrap_executable = lambda: bubblewrap
        self.compatibility_client.backend = "umu_proton"
        trusted_game = SimpleNamespace(
            runtime_target="windows_game",
            anti_cheat_profile="not_required",
            compatibility_path_allowed=True,
        )
        with patch("nexaos_windows_apps.lookup_known_app_profile", return_value=trusted_game):
            with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
                self.runner.launch_application(selected, self.prefix)
        command, options = self.calls[0]
        self.assertEqual(command[0], str(bubblewrap.resolve()))
        self.assertIn(str(self.umu.resolve()), command)
        self.assertEqual(options["env"]["GAMEID"], "umu-12345")
        self.assertEqual(options["env"]["STORE"], "egs")
        self.assertEqual(options["env"]["WINEPREFIX"], str(self.prefix_path))
        self.assertEqual(options["env"]["PROTONPATH"], str(proton_root.resolve()))
        self.assertEqual(options["env"]["PROTON_USE_WOW64"], "1")
        profile = self.compatibility_client.runtime_profiles[0]
        self.assertEqual(profile.category, "game")
        self.assertEqual(profile.core_policy["preferred"], "proton_umu")
        self.assertEqual(profile.core_policy["proton_version"], "11.0-3")
        self.assertIs(self.compatibility_client.runtime_managers[0], self.runtime_manager)
        self.assertEqual(
            self.runtime_initializations[0][1]["env"]["PROTONPATH"],
            str(proton_root.resolve()),
        )

    def test_unmapped_umu_workload_keeps_neutral_game_id_and_no_store(self) -> None:
        environment = self.runner.build_umu_environment(self.prefix)
        self.assertEqual(environment["GAMEID"], "0")
        self.assertNotIn("STORE", environment)

    def test_launch_preserves_api_family_import_profile_for_desktop_diagnostics(self) -> None:
        profile = (
            ApiFamilyRequirement("cng", ("bcrypt.dll",)),
            ApiFamilyRequirement("user32", ("user32.dll",)),
        )
        self.app_inspector.hints = WindowsExecutableHints(
            architecture="x64",
            graphics_requirement="none",
            imported_libraries=("bcrypt.dll", "user32.dll"),
            api_family_requirements=profile,
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.launch_application(self.app, self.prefix)

        self.assertEqual(self.runner.last_api_family_requirements, profile)
        self.assertEqual(len(self.calls), 1)

    def test_launch_preserves_managed_runtime_assessment_for_desktop_diagnostics(self) -> None:
        self.app_inspector.assessment = SimpleNamespace(
            status="frameworks_not_found",
            summary="Declared .NET frameworks were not found in standard prefix locations.",
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.launch_application(self.app, self.prefix)

        self.assertEqual(
            self.runner.last_runtime_assessment.status,
            "frameworks_not_found",
        )
        self.assertIn(
            "not found",
            self.runner.last_runtime_assessment.summary,
        )
        self.assertEqual(len(self.calls), 1)

    def test_launch_preserves_native_dependency_assessment_for_desktop_diagnostics(self) -> None:
        self.app_inspector.native_assessment = SimpleNamespace(
            status="missing_imports",
            summary="1 imported Visual C++ runtime DLL was not found in the application directory or selected prefix.",
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.launch_application(self.app, self.prefix)

        self.assertEqual(
            self.runner.last_native_runtime_assessment.status,
            "missing_imports",
        )
        self.assertIn("not found", self.runner.last_native_runtime_assessment.summary)
        # Missing DLL evidence is diagnostic only for now; it does not silently
        # install an unverified redistributable or block a potentially app-local load.
        self.assertEqual(len(self.calls), 1)

    def test_maps_missing_visual_cpp_runtimes_to_fixed_winetricks_verbs(self) -> None:
        self.app_inspector.native_assessment = SimpleNamespace(
            status="missing_imports",
            runtimes=(
                SimpleNamespace(
                    runtime_id="vc_redist_v14",
                    missing_libraries=("msvcp140.dll",),
                ),
                SimpleNamespace(
                    runtime_id="vc_redist_2013",
                    missing_libraries=("msvcr120.dll",),
                ),
            ),
        )

        verbs = self.runner.native_runtime_repair_verbs(
            self.app.executable, self.prefix
        )

        self.assertEqual(verbs, ("vcrun2022", "vcrun2013"))
        self.assertEqual(
            self.app_inspector.native_assessment_calls[-1],
            (self.app_path, self.prefix_path, "win64"),
        )

    def test_maps_missing_gdiplus_and_msxml_to_fixed_winetricks_verbs(self) -> None:
        self.app_inspector.native_assessment = SimpleNamespace(
            status="missing_imports",
            runtimes=(
                SimpleNamespace(runtime_id="gdi_plus", missing_libraries=("gdiplus.dll",)),
                SimpleNamespace(runtime_id="msxml3", missing_libraries=("msxml3.dll",)),
                SimpleNamespace(runtime_id="msxml4", missing_libraries=("msxml4.dll",)),
                SimpleNamespace(runtime_id="msxml6", missing_libraries=("msxml6.dll",)),
            ),
        )

        self.assertEqual(
            self.runner.native_runtime_repair_verbs(self.app.executable, self.prefix),
            ("gdiplus", "msxml3", "msxml4", "msxml6"),
        )

    def test_maps_legacy_cpp_vb_xml_and_rich_edit_repairs(self) -> None:
        self.app_inspector.native_assessment = SimpleNamespace(
            status="missing_imports",
            runtimes=(
                SimpleNamespace(runtime_id="vc_redist_6", missing_libraries=("mfc42.dll",)),
                SimpleNamespace(runtime_id="vc_redist_2003", missing_libraries=("mfc71.dll",)),
                SimpleNamespace(runtime_id="vc_redist_2005", missing_libraries=("mfc80u.dll",)),
                SimpleNamespace(runtime_id="vc_redist_2012", missing_libraries=("mfc110u.dll",)),
                SimpleNamespace(runtime_id="vc_redist_v14", missing_libraries=("mfc140u.dll",)),
                SimpleNamespace(runtime_id="visual_basic_6", missing_libraries=("msvbvm60.dll",)),
                SimpleNamespace(runtime_id="xml_lite", missing_libraries=("xmllite.dll",)),
                SimpleNamespace(runtime_id="rich_edit_20", missing_libraries=("riched20.dll",)),
                SimpleNamespace(runtime_id="rich_edit_41", missing_libraries=("msftedit.dll",)),
                SimpleNamespace(runtime_id="line_services", missing_libraries=("msls31.dll",)),
            ),
        )

        self.assertEqual(
            self.runner.native_runtime_repair_verbs(self.app.executable, self.prefix),
            (
                "vcrun6sp6", "vcrun2003", "vcrun2005", "vcrun2012",
                "vcrun2022", "vb6run", "xmllite", "riched20",
                "msftedit", "msls31",
            ),
        )

    def test_starts_gdiplus_and_msxml_repairs_only_after_catalogue_verification(self) -> None:
        self.app_inspector.native_assessment = SimpleNamespace(
            status="missing_imports",
            runtimes=(
                SimpleNamespace(runtime_id="gdi_plus", missing_libraries=("gdiplus.dll",)),
                SimpleNamespace(runtime_id="msxml3", missing_libraries=("msxml3.dll",)),
                SimpleNamespace(runtime_id="msxml4", missing_libraries=("msxml4.dll",)),
                SimpleNamespace(runtime_id="msxml6", missing_libraries=("msxml6.dll",)),
            ),
        )

        process = self.runner.start_native_runtime_repair(
            self.app.executable, self.prefix
        )

        self.assertEqual(process.pid, 1234)
        self.assertEqual(
            self.runtime_initializations[-1][0],
            [str(self.winetricks.resolve()), "list-all"],
        )
        command, options = self.calls[-1]
        self.assertEqual(
            command,
            [str(self.winetricks.resolve()), "gdiplus", "msxml3", "msxml4", "msxml6"],
        )
        self.assertEqual(options["env"]["WINEPREFIX"], str(self.prefix_path))
        self.assertEqual(options["env"]["WINEARCH"], "win64")
        self.assertNotIn("-q", command)
        self.assertNotIn("--force", command)

    def test_starts_native_runtime_repair_without_shell_or_quiet_license_bypass(self) -> None:
        self.app_inspector.native_assessment = SimpleNamespace(
            status="missing_imports",
            runtimes=(
                SimpleNamespace(
                    runtime_id="vc_redist_v14",
                    missing_libraries=("msvcp140.dll",),
                ),
            ),
        )

        process = self.runner.start_native_runtime_repair(
            self.app.executable, self.prefix
        )

        self.assertEqual(process.pid, 1234)
        self.assertEqual(
            self.runtime_initializations[-1][0],
            [str(self.winetricks.resolve()), "list-all"],
        )
        command, options = self.calls[-1]
        self.assertEqual(command, [str(self.winetricks.resolve()), "vcrun2022"])
        self.assertEqual(options["env"]["WINEPREFIX"], str(self.prefix_path))
        self.assertEqual(options["env"]["WINEARCH"], "win64")
        self.assertEqual(options["stdin"], subprocess.DEVNULL)
        self.assertEqual(options["stdout"], subprocess.DEVNULL)
        self.assertEqual(options["stderr"], subprocess.DEVNULL)
        self.assertTrue(options["close_fds"])
        self.assertTrue(options["start_new_session"])
        self.assertNotIn("-q", command)
        self.assertNotIn("--force", command)

    def test_maps_missing_legacy_directx_components_to_architecture_aware_verbs(self) -> None:
        self.app_inspector.hints = WindowsExecutableHints(
            architecture="x64",
            graphics_requirement="none",
            imported_libraries=(),
        )
        self.app_inspector.native_assessment = SimpleNamespace(
            status="missing_imports",
            runtimes=(
                SimpleNamespace(runtime_id="directx_d3dx9", missing_libraries=("d3dx9_43.dll",)),
                SimpleNamespace(runtime_id="directx_d3dcompiler_47", missing_libraries=("d3dcompiler_47.dll",)),
                SimpleNamespace(runtime_id="directx_dinput8", missing_libraries=("dinput8.dll",)),
                SimpleNamespace(runtime_id="directx_xinput", missing_libraries=("xinput1_3.dll",)),
                SimpleNamespace(runtime_id="directx_xact", missing_libraries=("xactengine3_2.dll",)),
                SimpleNamespace(runtime_id="directx_xaudio29", missing_libraries=("xaudio2_9.dll",)),
            ),
        )

        self.assertEqual(
            self.runner.native_runtime_repair_verbs(self.app.executable, self.prefix),
            ("d3dx9", "d3dcompiler_47", "dinput8", "xinput", "xact_x64", "xaudio29"),
        )

        self.app_inspector.hints = WindowsExecutableHints(
            architecture="x86",
            graphics_requirement="none",
            imported_libraries=(),
        )
        self.app_inspector.native_assessment = SimpleNamespace(
            status="missing_imports",
            runtimes=(
                SimpleNamespace(runtime_id="directx_xact", missing_libraries=("xactengine3_2.dll",)),
            ),
        )
        self.assertEqual(
            self.runner.native_runtime_repair_verbs(self.app.executable, self.prefix),
            ("xact",),
        )


    def test_rejects_winetricks_verbs_missing_from_the_installed_catalogue(self) -> None:
        self.app_inspector.native_assessment = SimpleNamespace(
            status="missing_imports",
            runtimes=(
                SimpleNamespace(runtime_id="vc_redist_v14", missing_libraries=("msvcp140.dll",)),
            ),
        )
        self.available_winetricks_verbs.remove("vcrun2022")

        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaisesRegex(WindowsAppError, "does not provide"):
                self.runner.start_native_runtime_repair(self.app.executable, self.prefix)

        self.assertEqual(self.calls, [])
        self.assertEqual(
            self.runtime_initializations[-1][0],
            [str(self.winetricks.resolve()), "list-all"],
        )


    def test_rejects_unreadable_winetricks_catalogue_without_running_repair(self) -> None:
        self.app_inspector.native_assessment = SimpleNamespace(
            status="missing_imports",
            runtimes=(
                SimpleNamespace(runtime_id="vc_redist_v14", missing_libraries=("msvcp140.dll",)),
            ),
        )
        self.winetricks_catalog_returncode = 1

        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaisesRegex(WindowsAppError, "catalogue is unavailable"):
                self.runner.start_native_runtime_repair(self.app.executable, self.prefix)

        self.assertEqual(self.calls, [])


    def test_does_not_apply_winetricks_repair_to_umu_proton_prefixes(self) -> None:
        self.runner.compatibility_client = FakeCompatibilityClient(
            status="ready",
            backend="umu_proton",
            launch_permitted=True,
        )
        self.app_inspector.native_assessment = SimpleNamespace(
            status="missing_imports",
            runtimes=(
                SimpleNamespace(
                    runtime_id="vc_redist_v14",
                    missing_libraries=("msvcp140.dll",),
                ),
            ),
        )

        verbs = self.runner.native_runtime_repair_verbs(
            self.app.executable, self.prefix
        )

        self.assertEqual(verbs, ())
        self.assertEqual(self.calls, [])

    def test_unknown_missing_native_runtime_is_not_converted_to_an_untrusted_command(self) -> None:
        self.app_inspector.native_assessment = SimpleNamespace(
            status="missing_imports",
            runtimes=(
                SimpleNamespace(
                    runtime_id="unknown_runtime_family",
                    missing_libraries=("unknown.dll",),
                ),
            ),
        )

        with self.assertRaisesRegex(WindowsAppError, "no reviewed automatic repair mapping"):
            self.runner.native_runtime_repair_verbs(
                self.app.executable, self.prefix
            )
        self.assertEqual(self.calls, [])

    def test_maps_missing_legacy_dotnet_framework_to_reviewed_verb(self) -> None:
        self.app_inspector.hints = WindowsExecutableHints(
            architecture="x64",
            graphics_requirement="none",
            imported_libraries=(),
            runtime_requirements=SimpleNamespace(
                runtime_family="dotnet_framework",
                roll_forward=None,
            ),
        )
        self.app_inspector.assessment = SimpleNamespace(
            status="wine_mono_prefix_runtime_missing",
            runtime_family="dotnet_framework",
            target_framework=".NETFramework,Version=v4.8,Profile=Client",
            frameworks=(),
        )

        verbs = self.runner.managed_runtime_repair_verbs(
            self.app.executable, self.prefix
        )

        self.assertEqual(verbs, ("dotnet48",))
        self.assertEqual(self.app_inspector.assessment_calls[-1],
                         (self.app_path, self.prefix_path, "win64"))

    def test_maps_modern_windows_desktop_framework_to_matching_major_runtime(self) -> None:
        self.app_inspector.hints = WindowsExecutableHints(
            architecture="x64",
            graphics_requirement="none",
            imported_libraries=(),
            runtime_requirements=SimpleNamespace(
                runtime_family="dotnet",
                roll_forward="LatestPatch",
            ),
        )
        self.app_inspector.assessment = SimpleNamespace(
            status="frameworks_not_found",
            runtime_family="dotnet",
            frameworks=(
                SimpleNamespace(
                    name="Microsoft.WindowsDesktop.App",
                    required_version="10.0.1",
                    available_versions=(),
                ),
            ),
        )

        verbs = self.runner.managed_runtime_repair_verbs(
            self.app.executable, self.prefix
        )

        self.assertEqual(verbs, ("dotnetdesktop10",))

    def test_maps_modern_core_runtime_and_deduplicates_shared_framework_verbs(self) -> None:
        self.app_inspector.hints = WindowsExecutableHints(
            architecture="x64",
            graphics_requirement="none",
            imported_libraries=(),
            runtime_requirements=SimpleNamespace(
                runtime_family="dotnet",
                roll_forward=None,
            ),
        )
        self.app_inspector.assessment = SimpleNamespace(
            status="frameworks_not_found",
            runtime_family="dotnet",
            frameworks=(
                SimpleNamespace(
                    name="Microsoft.NETCore.App",
                    required_version="8.0.5",
                    available_versions=(),
                ),
                SimpleNamespace(
                    name="Microsoft.NETCore.App",
                    required_version="8.0.7",
                    available_versions=(),
                ),
            ),
        )

        verbs = self.runner.managed_runtime_repair_verbs(
            self.app.executable, self.prefix
        )

        self.assertEqual(verbs, ("dotnet8",))

    def test_maps_supported_modern_core_and_desktop_framework_majors(self) -> None:
        cases = (
            ("Microsoft.NETCore.App", "2.1.30", "dotnetcore2"),
            ("Microsoft.NETCore.App", "3.1.32", "dotnetcore3"),
            ("Microsoft.NETCore.App", "6.0.36", "dotnet6"),
            ("Microsoft.NETCore.App", "7.0.20", "dotnet7"),
            ("Microsoft.NETCore.App", "8.0.5", "dotnet8"),
            ("Microsoft.NETCore.App", "9.0.1", "dotnet9"),
            ("Microsoft.NETCore.App", "10.0.1", "dotnet10"),
            ("Microsoft.WindowsDesktop.App", "3.1.32", "dotnetcoredesktop3"),
            ("Microsoft.WindowsDesktop.App", "6.0.1", "dotnetdesktop6"),
            ("Microsoft.WindowsDesktop.App", "7.0.1", "dotnetdesktop7"),
            ("Microsoft.WindowsDesktop.App", "8.0.1", "dotnetdesktop8"),
            ("Microsoft.WindowsDesktop.App", "9.0.1", "dotnetdesktop9"),
            ("Microsoft.WindowsDesktop.App", "10.0.1", "dotnetdesktop10"),
        )
        for framework, version, expected_verb in cases:
            with self.subTest(framework=framework, version=version):
                self.app_inspector.hints = WindowsExecutableHints(
                    architecture="x64",
                    graphics_requirement="none",
                    imported_libraries=(),
                    runtime_requirements=SimpleNamespace(
                        runtime_family="dotnet",
                        roll_forward=None,
                    ),
                )
                self.app_inspector.assessment = SimpleNamespace(
                    status="frameworks_not_found",
                    runtime_family="dotnet",
                    frameworks=(
                        SimpleNamespace(
                            name=framework,
                            required_version=version,
                            available_versions=(),
                        ),
                    ),
                )
                self.assertEqual(
                    self.runner.managed_runtime_repair_verbs(
                        self.app.executable, self.prefix
                    ),
                    (expected_verb,),
                )

    def test_does_not_guess_unsupported_or_exact_patch_dotnet_runtime(self) -> None:
        for framework, version, roll_forward in (
            ("Microsoft.AspNetCore.App", "8.0.5", None),
            ("Microsoft.WindowsDesktop.App", "5.0.1", None),
            ("Microsoft.NETCore.App", "2.0.0", None),
            ("Microsoft.NETCore.App", "3.0.0", None),
            ("Microsoft.NETCore.App", "8.0.5", "Disable"),
        ):
            with self.subTest(framework=framework, version=version,
                              roll_forward=roll_forward):
                self.app_inspector.hints = WindowsExecutableHints(
                    architecture="x64",
                    graphics_requirement="none",
                    imported_libraries=(),
                    runtime_requirements=SimpleNamespace(
                        runtime_family="dotnet",
                        roll_forward=roll_forward,
                    ),
                )
                self.app_inspector.assessment = SimpleNamespace(
                    status="frameworks_not_found",
                    runtime_family="dotnet",
                    frameworks=(
                        SimpleNamespace(
                            name=framework,
                            required_version=version,
                            available_versions=(),
                        ),
                    ),
                )
                self.assertEqual(
                    self.runner.managed_runtime_repair_verbs(
                        self.app.executable, self.prefix
                    ),
                    (),
                )

    def test_does_not_apply_managed_runtime_winetricks_to_umu_prefix(self) -> None:
        self.runner.compatibility_client = FakeCompatibilityClient(
            status="ready",
            backend="umu_proton",
            launch_permitted=True,
        )
        self.app_inspector.hints = WindowsExecutableHints(
            architecture="x64",
            graphics_requirement="none",
            imported_libraries=(),
            runtime_requirements=SimpleNamespace(
                runtime_family="dotnet_framework",
                roll_forward=None,
            ),
        )
        self.app_inspector.assessment = SimpleNamespace(
            status="wine_mono_prefix_runtime_missing",
            runtime_family="dotnet_framework",
            target_framework=".NETFramework,Version=v4.8",
            frameworks=(),
        )

        self.assertEqual(
            self.runner.managed_runtime_repair_verbs(
                self.app.executable, self.prefix
            ),
            (),
        )

    def test_combines_native_and_managed_runtime_repairs_without_duplicates(self) -> None:
        self.app_inspector.native_assessment = SimpleNamespace(
            status="missing_imports",
            runtimes=(
                SimpleNamespace(
                    runtime_id="vc_redist_v14",
                    missing_libraries=("msvcp140.dll",),
                ),
            ),
        )
        self.app_inspector.hints = WindowsExecutableHints(
            architecture="x64",
            graphics_requirement="none",
            imported_libraries=(),
            runtime_requirements=SimpleNamespace(
                runtime_family="dotnet",
                roll_forward="LatestPatch",
            ),
        )
        self.app_inspector.assessment = SimpleNamespace(
            status="frameworks_not_found",
            runtime_family="dotnet",
            frameworks=(
                SimpleNamespace(
                    name="Microsoft.WindowsDesktop.App",
                    required_version="10.0.1",
                    available_versions=(),
                ),
            ),
        )

        self.assertEqual(
            self.runner.compatibility_runtime_repair_verbs(
                self.app.executable, self.prefix
            ),
            ("vcrun2022", "dotnetdesktop10"),
        )

    def test_blocked_nexa_compat_plan_prevents_application_launch(self) -> None:
        blocked_client = FakeCompatibilityClient(
            status="needs_anti_cheat_verification",
            backend="wine",
            launch_permitted=False,
            wine_executable=self.wine.resolve(),
        )
        runner = WindowsAppRunner(
            self.wine,
            launcher=lambda *_args, **_kwargs: self.fail("blocked app was launched"),
            compatibility_client=blocked_client,
            runtime_manager=FakeRuntimeManager(),
            app_inspector=FakeAppInspector(),
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaisesRegex(WindowsAppError, "anti-cheat requirements"):
                runner.launch_application(self.app, self.prefix)
        self.assertEqual(blocked_client.calls, [self.wine.resolve()])

    def test_known_unsupported_app_profiles_block_wine_launch_even_if_saved_profile_says_no_anticheat(self) -> None:
        cases = (
            ("GameLoop", "gameloop.exe", "Tencent Protect"),
            ("VALORANT", "valorant.exe", "Vanguard"),
            ("Roblox", "roblox.exe", "Linux is unsupported"),
        )
        for name, filename, expected in cases:
            with self.subTest(name=name):
                executable = self.root / filename
                executable.write_bytes(b"known application fixture")
                app = self.registry.add_application(
                    name,
                    executable,
                    self.prefix.name,
                    self.prefix.architecture,
                    anti_cheat="not_required",
                )
                with self.assertRaisesRegex(WindowsAppError, expected):
                    self.runner.launch_application(app, self.prefix)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.runtime_manager.calls, 0)

    def test_known_game_installers_are_blocked_before_runtime_initialization(self) -> None:
        cases = (
            ("GameLoop", "GameLoopInstaller.exe"),
            ("VALORANT", "VALORANT.exe"),
            ("Roblox", "RobloxPlayerInstaller.exe"),
        )
        for name, filename in cases:
            with self.subTest(name=name):
                installer = self.root / filename
                installer.write_bytes(b"known installer fixture")
                with self.assertRaises(WindowsAppError):
                    self.runner.install_program(installer, self.prefix)
        self.assertEqual(self.runtime_manager.calls, 0)

    def test_windows_chrome_exe_uses_normal_wine_install_and_launch_paths(self) -> None:
        installer = self.root / "ChromeSetup.exe"
        installer.write_bytes(b"Windows Chrome installer fixture")
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.install_program(installer, self.prefix)
        install_command, _ = self.calls[-1]
        self.assertEqual(install_command[0], str(self.wine.resolve()))
        self.assertEqual(install_command[-1], str(installer.resolve()))

        executable = self.root / "chrome.exe"
        executable.write_bytes(b"Windows Chrome executable fixture")
        app = self.registry.add_application(
            "Google Chrome",
            executable,
            self.prefix.name,
            self.prefix.architecture,
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.launch_application(app, self.prefix)
        launch_command, _ = self.calls[-1]
        self.assertEqual(launch_command[0], str(self.wine.resolve()))
        self.assertEqual(launch_command[-1], str(executable))
        self.assertEqual(self.compatibility_client.anti_cheat_calls, ["not_required", "not_required"])

    def test_fortnite_profile_overrides_stale_registry_state_and_blocks_without_eac_v2_evidence(self) -> None:
        executable = self.root / "FortniteClient-Win64-Shipping.exe"
        executable.write_bytes(b"Fortnite fixture")
        app = self.registry.add_application(
            "Fortnite",
            executable,
            self.prefix.name,
            self.prefix.architecture,
            anti_cheat="not_required",
        )
        blocked = FakeCompatibilityClient(
            status="needs_eac_linux_v2_verification",
            backend=None,
            launch_permitted=False,
            wine_executable=self.wine.resolve(),
        )
        runner = WindowsAppRunner(
            self.wine,
            launcher=lambda *_args, **_kwargs: self.fail("Fortnite launched without EAC Linux v2 approval"),
            compatibility_client=blocked,
            runtime_manager=FakeRuntimeManager(),
            app_inspector=FakeAppInspector(),
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaisesRegex(WindowsAppError, "EAC Linux v2"):
                runner.launch_application(app, self.prefix)
        self.assertEqual(blocked.anti_cheat_calls, ["easy_anti_cheat_linux_v2"])

    def test_microsoft_office_old_msi_and_modern_click_to_run_setup_use_windows_runtime(self) -> None:
        legacy_msi = self.root / "Office2016.msi"
        legacy_msi.write_bytes(b"Office 2016 MSI fixture")
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.install_program(legacy_msi, self.prefix)
        legacy_command, _ = self.calls[-1]
        self.assertEqual(
            legacy_command,
            [str(self.wine.resolve()), "msiexec", "/i", str(legacy_msi.resolve())],
        )

        modern_setup = self.root / "OfficeSetup.exe"
        modern_setup.write_bytes(b"Office Click-to-Run bootstrapper fixture")
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.install_program(modern_setup, self.prefix)
        modern_command, _ = self.calls[-1]
        self.assertEqual(modern_command[0], str(self.wine.resolve()))
        self.assertEqual(modern_command[-1], str(modern_setup.resolve()))

        word_executable = self.root / "WINWORD.EXE"
        word_executable.write_bytes(b"Microsoft Word fixture")
        app = self.registry.add_application(
            "Microsoft Office 2024",
            word_executable,
            self.prefix.name,
            self.prefix.architecture,
            anti_cheat="unknown",
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.launch_application(app, self.prefix)
        launch_command, _ = self.calls[-1]
        self.assertEqual(launch_command[0], str(self.wine.resolve()))
        self.assertEqual(launch_command[-1], str(word_executable))
        self.assertEqual(
            self.compatibility_client.anti_cheat_calls,
            ["not_required", "not_required", "not_required"],
        )

    def test_umu_registered_game_without_trusted_title_profile_is_blocked(self) -> None:
        registered = self.registry.update_umu_game_profile(
            self.app.app_id,
            "umu-12345",
            "egs",
            "UnreviewedGame",
            "8c0ebce8531110dfd06720d1f20214a41df66a8a",
        )
        blocked = FakeCompatibilityClient(
            status="needs_anti_cheat_verification",
            backend="umu_proton",
            launch_permitted=False,
        )
        self.runner.compatibility_client = blocked
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaisesRegex(WindowsAppError, "anti-cheat requirements"):
                self.runner.launch_application(registered, self.prefix)
        self.assertEqual(blocked.anti_cheat_calls, ["unknown"])
        self.assertEqual(self.calls, [])

    def test_legacy_registry_publisher_opt_in_is_downgraded_and_blocked(self) -> None:
        protected_executable = self.root / "publisher-enabled-eac-game.exe"
        protected_executable.write_bytes(b"protected game fixture")
        protected = self.registry.add_application(
            "Publisher-enabled EAC Game", protected_executable, self.prefix.name,
            self.prefix.architecture, anti_cheat="unknown",
        )
        database = self.registry.root / "applications.json"
        records = json.loads(database.read_text(encoding="utf-8"))
        protected_record = next(
            record for record in records if record["app_id"] == protected.app_id
        )
        protected_record["anti_cheat"] = "user_mode_linux_module_enabled"
        database.write_text(json.dumps(records), encoding="utf-8")
        database.chmod(0o600)
        protected = self.registry.get_application(protected.app_id)
        client = FakeCompatibilityClient(
            status="needs_publisher_enablement", backend=None, launch_permitted=False,
        )
        self.runner.compatibility_client = client
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaisesRegex(WindowsAppError, "publisher has not enabled"):
                self.runner.launch_application(protected, self.prefix)
        self.assertEqual(client.anti_cheat_calls, ["publisher_enablement_required"])
        self.assertEqual(self.calls, [])
        self.assertEqual(self.runtime_initializations, [])

    def test_launch_uses_the_registered_game_anti_cheat_profile(self) -> None:
        protected_executable = self.root / "protected-eac-v2-game.exe"
        protected_executable.write_bytes(b"EAC v2 game fixture")
        protected = self.registry.add_application(
            "Protected Game", protected_executable, self.prefix.name, self.prefix.architecture,
            anti_cheat="easy_anti_cheat_linux_v2",
        )
        blocked = FakeCompatibilityClient(
            status="needs_eac_linux_v2_verification",
            backend=None,
            launch_permitted=False,
            wine_executable=self.wine.resolve(),
        )
        runner = WindowsAppRunner(
            self.wine,
            launcher=lambda *_args, **_kwargs: self.fail("unverified anti-cheat title launched"),
            compatibility_client=blocked,
            runtime_manager=FakeRuntimeManager(),
            app_inspector=FakeAppInspector(),
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaisesRegex(WindowsAppError, "EAC Linux v2"):
                runner.launch_application(protected, self.prefix)
        self.assertEqual(blocked.anti_cheat_calls, ["easy_anti_cheat_linux_v2"])

    def test_unknown_legacy_registry_profile_is_forwarded_and_blocks_launch(self) -> None:
        app = WindowsApp(
            app_id="a" * 32,
            name="Legacy Game",
            executable=str(self.app_path),
            prefix_name=self.prefix.name,
            architecture="win64",
            created_at=self.prefix.created_at,
            anti_cheat="unknown",
        )
        blocked = FakeCompatibilityClient(
            status="needs_anti_cheat_verification",
            launch_permitted=False,
        )
        runner = WindowsAppRunner(
            self.wine,
            launcher=lambda *_args, **_kwargs: self.fail("unknown anti-cheat title launched"),
            compatibility_client=blocked,
            runtime_manager=FakeRuntimeManager(),
            app_inspector=FakeAppInspector(),
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaisesRegex(WindowsAppError, "anti-cheat requirements"):
                runner.launch_application(app, self.prefix)
        self.assertEqual(blocked.anti_cheat_calls, ["unknown"])

    def test_static_direct3d12_import_requests_vkd3d_compatibility_plan(self) -> None:
        self.runner.app_inspector = FakeAppInspector(
            WindowsExecutableHints(
                architecture="x64",
                graphics_requirement="direct3d12",
                imported_libraries=("d3d12.dll", "dxgi.dll"),
            )
        )
        self._write_vkd3d_prefix_fixture()
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.launch_application(self.app, self.prefix)
        self.assertEqual(self.compatibility_client.graphics_calls, ["direct3d12"])

    def test_umu_proton_is_initialized_before_direct3d12_launch(self) -> None:
        self.runner.app_inspector = FakeAppInspector(
            WindowsExecutableHints(
                architecture="x64",
                graphics_requirement="direct3d12",
                imported_libraries=("d3d12.dll", "dxgi.dll"),
            )
        )
        self.runner.compatibility_client = FakeCompatibilityClient(
            status="ready",
            backend="umu_proton",
            launch_permitted=True,
        )

        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.launch_application(self.app, self.prefix)

        self.assertEqual(
            self.runtime_initializations[0][0],
            [
                str(self.umu.resolve()),
                r"C:\windows\system32\cmd.exe",
                "/c",
                "exit",
                "0",
            ],
        )
        prep_env = self.runtime_initializations[0][1]["env"]
        self.assertEqual(prep_env["WINEPREFIX"], str(self.prefix_path))
        self.assertEqual(prep_env["GAMEID"], "0")
        self.assertEqual(prep_env["PROTON_VERB"], "run")
        self.assertEqual(
            prep_env["STEAM_COMPAT_INSTALL_PATH"],
            str(self.prefix_path / "drive_c"),
        )
        self.assertNotIn("LD_PRELOAD", prep_env)

        command, options = self.calls[0]
        expected_windows_path = "Z:" + str(self.app_path).replace("/", "\\")
        self.assertEqual(command, [str(self.umu.resolve()), expected_windows_path])
        self.assertEqual(options["env"]["WINEPREFIX"], str(self.prefix_path))
        self.assertEqual(options["env"]["GAMEID"], "0")
        self.assertEqual(options["env"]["PROTON_VERB"], "run")
        self.assertEqual(
            options["env"]["STEAM_COMPAT_INSTALL_PATH"],
            str(self.app_path.parent),
        )
        self.assertNotIn("WINEARCH", options["env"])

    def test_umu_runtime_initialization_failure_blocks_application_launch(self) -> None:
        self.runner.compatibility_client = FakeCompatibilityClient(
            status="ready",
            backend="umu_proton",
            launch_permitted=True,
        )
        self.runner._runtime_initializer = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=1, stdout="", stderr="runtime setup failed"
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaisesRegex(WindowsAppError, "could not prepare"):
                self.runner.launch_application(self.app, self.prefix)
        self.assertEqual(self.calls, [])

    def test_umu_can_install_msi_in_the_selected_prefix(self) -> None:
        self.runner.compatibility_client = FakeCompatibilityClient(
            status="ready",
            backend="umu_proton",
            launch_permitted=True,
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.install_program(self.msi_path, self.prefix)

        self.assertEqual(
            self.runtime_initializations[0][0],
            [
                str(self.umu.resolve()),
                r"C:\windows\system32\cmd.exe",
                "/c",
                "exit",
                "0",
            ],
        )
        command, options = self.calls[0]
        expected_msi_path = "Z:" + str(self.msi_path).replace("/", "\\")
        self.assertEqual(
            command,
            [str(self.umu.resolve()), "msiexec", "/i", expected_msi_path],
        )
        self.assertEqual(options["env"]["WINEPREFIX"], str(self.prefix_path))
        self.assertEqual(options["env"]["PROTON_VERB"], "run")
        self.assertEqual(
            options["env"]["STEAM_COMPAT_INSTALL_PATH"],
            str(self.msi_path.parent),
        )

    def test_umu_exe_installer_uses_a_wine_z_drive_path(self) -> None:
        self.runner.compatibility_client = FakeCompatibilityClient(
            status="ready",
            backend="umu_proton",
            launch_permitted=True,
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.install_program(self.app_path, self.prefix)

        command, options = self.calls[0]
        expected_windows_path = "Z:" + str(self.app_path).replace("/", "\\")
        self.assertEqual(command, [str(self.umu.resolve()), expected_windows_path])
        self.assertEqual(options["env"]["PROTON_VERB"], "run")
        self.assertEqual(
            options["env"]["STEAM_COMPAT_INSTALL_PATH"],
            str(self.app_path.parent),
        )

    def test_umu_rejects_host_paths_that_windows_cannot_address(self) -> None:
        invalid_directory = self.root / "invalid:name"
        invalid_directory.mkdir()
        invalid_executable = invalid_directory / "bad.exe"
        invalid_executable.write_bytes(b"fixture")
        invalid_app = WindowsApp(
            self.app.app_id,
            "Invalid Path",
            str(invalid_executable),
            self.prefix.name,
            self.prefix.architecture,
            self.app.created_at,
        )
        with self.assertRaisesRegex(WindowsAppError, "cannot be represented safely"):
            WindowsAppRunner.build_umu_application_command(self.umu, invalid_app)

    def test_direct3d12_launch_is_blocked_when_selected_prefix_is_unconfigured(self) -> None:
        self.runner.app_inspector = FakeAppInspector(
            WindowsExecutableHints(
                architecture="x64",
                graphics_requirement="direct3d12",
                imported_libraries=("d3d12.dll", "dxgi.dll"),
            )
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaisesRegex(WindowsAppError, "graphics runtime"):
                self.runner.launch_application(self.app, self.prefix)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.compatibility_client.graphics_calls, ["direct3d12"])

    def test_x64_executable_is_rejected_by_a_32_bit_prefix(self) -> None:
        prefix32 = WinePrefix(
            name=self.prefix.name,
            architecture="win32",
            state="ready",
            path=self.prefix_path,
            created_at=self.prefix.created_at,
        )
        app32 = self.app.__class__(
            self.app.app_id,
            self.app.name,
            self.app.executable,
            self.app.prefix_name,
            "win32",
            self.app.created_at,
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaisesRegex(WindowsAppError, "requires a 64-bit"):
                self.runner.launch_application(app32, prefix32)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.compatibility_client.calls, [])

    def test_inspection_failure_prevents_unprofiled_executable_launch(self) -> None:
        self.runner.app_inspector = FakeAppInspector(
            error=PeInspectionError("fixture inspection failure")
        )
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaisesRegex(WindowsAppError, "could not safely inspect"):
                self.runner.launch_application(self.app, self.prefix)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.compatibility_client.calls, [])

    def test_installs_selected_msi_in_the_chosen_prefix(self) -> None:
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            self.runner.install_program(self.msi_path, self.prefix)
        command, options = self.calls[0]
        self.assertEqual(command, [str(self.wine.resolve()), "msiexec", "/i", str(self.msi_path)])
        self.assertEqual(options["env"]["WINEPREFIX"], str(self.prefix_path))
        self.assertEqual(self.compatibility_client.calls, [self.wine.resolve()])
        self.assertEqual(self.runtime_manager.calls, 1)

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




class FakePrefixManager:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.prefixes: list[WinePrefix] = []

    def list_prefixes(self) -> tuple[WinePrefix, ...]:
        return tuple(self.prefixes)

    def create(self, name: str, architecture: str = "win64") -> WinePrefix:
        path = self.root / name
        path.mkdir(mode=0o700, parents=True)
        (path / "drive_c" / "Program Files").mkdir(parents=True)
        prefix = WinePrefix(
            name=name,
            architecture=architecture,
            state="ready",
            path=path,
            created_at="2026-12-06T00:00:00+00:00",
        )
        self.prefixes.append(prefix)
        return prefix


class FakeInstallerProcess:
    def __init__(self, returncode: int = 0) -> None:
        self.returncode = returncode
        self.wait_calls = 0

    def wait(self) -> int:
        self.wait_calls += 1
        return self.returncode


class FakeInstallRunner:
    def __init__(self, *, returncode: int = 0, create_candidate: bool = True) -> None:
        self.returncode = returncode
        self.create_candidate = create_candidate
        self.calls: list[tuple[Path, WinePrefix]] = []
        self.process = FakeInstallerProcess(returncode)
        self.runtime_calls = 0

    def ensure_runtime_ready(self) -> None:
        self.runtime_calls += 1

    def install_program(self, installer: Path, prefix: WinePrefix) -> FakeInstallerProcess:
        self.calls.append((installer, prefix))
        if self.create_candidate:
            app_dir = Path(prefix.path) / "drive_c" / "Program Files" / "Sample Editor"
            app_dir.mkdir(parents=True, exist_ok=True)
            (app_dir / "SampleEditor.exe").write_bytes(b"Windows application payload")
            (app_dir / "unins000.exe").write_bytes(b"uninstaller helper")
            (app_dir / "setup.exe").write_bytes(b"setup helper")
        return self.process


class WindowsAppAutoSetupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="nexaos-auto-setup-")
        self.root = Path(self.temporary.name)
        self.prefix_root = self.root / "prefixes"
        self.prefix_root.mkdir(mode=0o700)
        self.installer = self.root / "sample-editor-setup.exe"
        self.installer.write_bytes(b"Windows installer payload")
        self.prefix_manager = FakePrefixManager(self.prefix_root)
        self.runner = FakeInstallRunner()
        self.coordinator = WindowsAppAutoSetup(self.prefix_manager, self.runner)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_automatic_setup_creates_dedicated_prefix_runs_installer_and_discovers_app(self) -> None:
        result = self.coordinator.install(self.installer, "Sample Editor")

        self.assertEqual(result.app_name, "Sample Editor")
        self.assertEqual(result.prefix.name, "sample-editor")
        self.assertEqual(result.prefix.architecture, "win64")
        self.assertEqual(result.installer_returncode, 0)
        self.assertEqual(self.runner.calls[0][0], self.installer)
        self.assertEqual(self.runner.calls[0][1], result.prefix)
        self.assertEqual(self.runner.process.wait_calls, 1)
        self.assertEqual(self.runner.runtime_calls, 1)
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].name, "SampleEditor")
        self.assertTrue(result.candidates[0].executable.is_file())

    def test_unique_prefix_name_is_allocated_without_overwriting_existing_prefix(self) -> None:
        self.prefix_manager.create("sample-editor", "win64")
        result = self.coordinator.install(self.installer, "Sample Editor")
        self.assertEqual(result.prefix.name, "sample-editor-2")
        self.assertEqual(len(self.prefix_manager.list_prefixes()), 2)

    def test_candidate_scan_excludes_uninstallers_setup_helpers_and_symlinks(self) -> None:
        prefix = self.prefix_manager.create("candidate-test", "win64")
        app_dir = Path(prefix.path) / "drive_c" / "Program Files" / "Real App"
        app_dir.mkdir(parents=True)
        app = app_dir / "RealApp.exe"
        app.write_bytes(b"main application payload")
        (app_dir / "unins000.exe").write_bytes(b"uninstaller")
        (app_dir / "setup.exe").write_bytes(b"installer helper")
        external = self.root / "outside.exe"
        external.write_bytes(b"outside")
        (app_dir / "linked.exe").symlink_to(external)

        candidates = WindowsAppAutoSetup.discover_installed_executables(prefix, "Real App")
        self.assertEqual([candidate.executable for candidate in candidates], [app])

    def test_candidate_scan_uses_bounded_common_install_locations(self) -> None:
        prefix = self.prefix_manager.create("bounded-scan", "win64")
        program_files = Path(prefix.path) / "drive_c" / "Program Files" / "Editor"
        roaming = Path(prefix.path) / "drive_c" / "users" / "user" / "AppData" / "Roaming" / "Helper"
        program_files.mkdir(parents=True)
        roaming.mkdir(parents=True)
        preferred = program_files / "Editor.exe"
        lower_score = roaming / "Helper.exe"
        preferred.write_bytes(b"x" * (128 * 1024))
        lower_score.write_bytes(b"helper")
        candidates = WindowsAppAutoSetup.discover_installed_executables(prefix, "Editor")
        self.assertGreaterEqual(len(candidates), 2)
        self.assertEqual(candidates[0].executable, preferred)
        self.assertLessEqual(len(candidates), WindowsAppAutoSetup.MAX_CANDIDATES)

    def test_invalid_installer_is_rejected_before_creating_prefix(self) -> None:
        invalid = self.root / "readme.txt"
        invalid.write_text("not an installer", encoding="utf-8")
        with self.assertRaises(WindowsAppError):
            self.coordinator.install(invalid, "Sample Editor")
        self.assertEqual(self.prefix_manager.list_prefixes(), ())
        link = self.root / "linked-installer.exe"
        link.symlink_to(self.installer)
        with self.assertRaises(WindowsAppError):
            self.coordinator.install(link, "Sample Editor")
        self.assertEqual(self.prefix_manager.list_prefixes(), ())

    def test_nonzero_installer_exit_is_preserved_when_app_was_detected(self) -> None:
        self.runner.returncode = 1
        self.runner.process.returncode = 1
        result = self.coordinator.install(self.installer, "Sample Editor")
        self.assertEqual(result.installer_returncode, 1)
        self.assertEqual(len(result.candidates), 1)

    def test_completed_installer_without_executable_keeps_prefix_for_recovery(self) -> None:
        self.runner.create_candidate = False
        result = self.coordinator.install(self.installer, "No Entry Point")
        self.assertEqual(result.prefix.state, "ready")
        self.assertEqual(result.candidates, ())
        self.assertEqual(len(self.prefix_manager.list_prefixes()), 1)

    def test_supports_a_32_bit_prefix_when_requested_by_a_future_profile(self) -> None:
        result = self.coordinator.install(self.installer, "Legacy App", architecture="win32")
        self.assertEqual(result.prefix.architecture, "win32")


if __name__ == "__main__":
    unittest.main()
