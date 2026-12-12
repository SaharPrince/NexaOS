from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nexaos_compat_runtime import CompatibilityPlan, NexaCompatError
from nexaos_compat_launchers import (
    SteamManagedWorkloadReference,
    SteamProtonAdapter,
    UmuProtonAdapter,
    UmuWorkloadProfile,
)


class UmuProtonAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="nexa-umu-adapter-")
        self.home = Path(self.temporary.name) / "home"
        self.home.mkdir()
        self.runtime = Path(self.temporary.name) / "umu-run"
        self.runtime.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.runtime.chmod(0o700)
        self.executable = Path(self.temporary.name) / "WindowsApp.exe"
        self.executable.write_bytes(b"MZ-test-executable")
        self.calls: list[tuple[list[str], dict]] = []

        def runner(command, **kwargs):
            self.calls.append((list(command), kwargs))
            return object()

        self.adapter = UmuProtonAdapter(
            home=self.home,
            umu_executable=self.runtime,
            process_runner=runner,
        )
        self.profile = UmuWorkloadProfile(
            profile_id="sample-workload",
            workload_id="umu-sample-workload",
            executable=self.executable,
            arguments=("-windowed", "--config", "user settings.ini"),
            store_id="gog",
        )
        self.ready_plan = CompatibilityPlan(
            status="ready",
            backend="umu_proton",
            graphics="dxvk",
            launch_permitted=True,
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_launches_windows_workload_through_umu_with_separate_arguments(self) -> None:
        self.adapter.launch(self.profile, self.ready_plan)
        command, options = self.calls[0]
        expected_windows_path = "Z:" + str(self.executable.resolve()).replace("/", "\\")
        self.assertEqual(command, [
            str(self.runtime.resolve()), expected_windows_path,
            "-windowed", "--config", "user settings.ini",
        ])
        self.assertEqual(options["cwd"], str(self.executable.parent))
        self.assertTrue(options["close_fds"])
        environment = options["env"]
        prefix = Path(environment["WINEPREFIX"])
        self.assertTrue(prefix.is_dir())
        self.assertEqual(environment["GAMEID"], "umu-sample-workload")
        self.assertEqual(environment["STEAM_COMPAT_INSTALL_PATH"], str(self.executable.parent))
        self.assertEqual(environment["STORE"], "gog")
        self.assertEqual(environment["HOME"], str(self.home))
        self.assertEqual(environment["PATH"], "/usr/bin:/usr/games:/bin")
        self.assertEqual(prefix.parent.name, "prefixes")
        self.assertEqual(prefix.stat().st_mode & 0o777, 0o700)
        selection_path = prefix.parent / "sample-workload.runtime-selection.json"
        selection = json.loads(selection_path.read_text(encoding="utf-8"))
        self.assertEqual(selection["schema_version"], 1)
        self.assertEqual(selection["event"], "runtime_selection_before_process_start")
        self.assertEqual(selection["runtime"]["selection"], "umu_managed_default")
        self.assertEqual(selection["runtime"]["identity_status"], "not_captured_by_adapter")
        self.assertEqual(selection_path.stat().st_mode & 0o777, 0o600)

    def test_rejects_paths_that_cannot_be_addressed_through_wines_z_drive(self) -> None:
        invalid_directory = Path(self.temporary.name) / "invalid:name"
        invalid_directory.mkdir()
        executable = invalid_directory / "WindowsApp.exe"
        executable.write_bytes(b"MZ-test-executable")
        profile = UmuWorkloadProfile(
            "invalid-path-workload", "umu-invalid-path", executable
        )
        with self.assertRaises(NexaCompatError):
            self.adapter.launch(profile, self.ready_plan)
        self.assertEqual(self.calls, [])

    def test_custom_proton_path_is_resolved_and_passed_without_shell_parsing(self) -> None:
        proton = Path(self.temporary.name) / "UMU-Proton"
        proton.mkdir(mode=0o700)
        entrypoint = proton / "proton"
        entrypoint.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        entrypoint.chmod(0o700)
        manifest = proton / "toolmanifest.vdf"
        manifest.write_text('"manifest" { "version" "test-1" }', encoding="utf-8")
        profile = UmuWorkloadProfile(
            "sample-workload", "umu-sample-workload", self.executable,
            arguments=("argument with spaces",), proton_path=proton,
        )
        self.adapter.launch(profile, self.ready_plan)
        command, options = self.calls[0]
        self.assertEqual(command[-1], "argument with spaces")
        self.assertEqual(options["env"]["PROTONPATH"], str(proton.resolve()))
        selection_path = self.home / ".local/share/nexaos/compat/prefixes/sample-workload.runtime-selection.json"
        selection = json.loads(selection_path.read_text(encoding="utf-8"))
        runtime = selection["runtime"]
        self.assertEqual(runtime["selection"], "explicit_proton_path")
        self.assertEqual(runtime["identity_status"], "control_file_fingerprint_recorded")
        self.assertEqual(runtime["name"], "UMU-Proton")
        self.assertEqual(runtime["manifest_name"], "toolmanifest.vdf")
        self.assertEqual(runtime["manifest_sha256"], hashlib.sha256(manifest.read_bytes()).hexdigest())
        self.assertEqual(runtime["proton_entrypoint_sha256"], hashlib.sha256(entrypoint.read_bytes()).hexdigest())
        self.assertEqual(len(runtime["fingerprint_sha256"]), 64)
        self.assertEqual(runtime["fingerprint_scope"], "proton_entrypoint_and_tool_manifest_only")

    def test_incomplete_explicit_proton_runtime_is_rejected_before_process_start(self) -> None:
        proton = Path(self.temporary.name) / "Incomplete-Proton"
        proton.mkdir(mode=0o700)
        profile = UmuWorkloadProfile(
            "sample-workload", "umu-sample-workload", self.executable,
            proton_path=proton,
        )
        with self.assertRaises(NexaCompatError):
            self.adapter.launch(profile, self.ready_plan)
        self.assertEqual(self.calls, [])

    def test_symlinked_explicit_proton_entrypoint_is_rejected(self) -> None:
        proton = Path(self.temporary.name) / "Symlinked-Proton"
        proton.mkdir(mode=0o700)
        target = Path(self.temporary.name) / "external-proton"
        target.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        target.chmod(0o700)
        (proton / "proton").symlink_to(target)
        (proton / "toolmanifest.vdf").write_text('"manifest" {}', encoding="utf-8")
        profile = UmuWorkloadProfile(
            "sample-workload", "umu-sample-workload", self.executable,
            proton_path=proton,
        )
        with self.assertRaises(NexaCompatError):
            self.adapter.launch(profile, self.ready_plan)
        self.assertEqual(self.calls, [])

    def test_blocked_or_wrong_backend_plan_never_starts_a_process(self) -> None:
        blocked = CompatibilityPlan(
            "needs_anti_cheat_verification", "umu_proton", "none", False
        )
        wrong_backend = CompatibilityPlan("ready", "wine", "none", True)
        for plan in (blocked, wrong_backend):
            with self.subTest(plan=plan):
                with self.assertRaises(NexaCompatError):
                    self.adapter.launch(self.profile, plan)
        self.assertEqual(self.calls, [])

    def test_rejects_invalid_workload_ids_and_unsupported_store(self) -> None:
        invalid_profiles = (
            UmuWorkloadProfile("../escape", "umu-workload", self.executable),
            UmuWorkloadProfile("sample-workload", "../escape", self.executable),
            UmuWorkloadProfile("sample-workload", "umu-workload", self.executable, store_id="unknown"),
        )
        for profile in invalid_profiles:
            with self.subTest(profile=profile):
                with self.assertRaises(NexaCompatError):
                    self.adapter.launch(profile, self.ready_plan)
        self.assertEqual(self.calls, [])

    def test_rejects_missing_or_non_exe_windows_targets(self) -> None:
        missing = UmuWorkloadProfile(
            "missing-workload", "umu-missing", self.executable.with_name("missing.exe")
        )
        not_exe = Path(self.temporary.name) / "workload.bin"
        not_exe.write_bytes(b"fixture")
        wrong_type = UmuWorkloadProfile("wrong-type", "umu-wrong", not_exe)
        for profile in (missing, wrong_type):
            with self.subTest(profile=profile):
                with self.assertRaises(NexaCompatError):
                    self.adapter.launch(profile, self.ready_plan)
        self.assertEqual(self.calls, [])

    def test_environment_drops_loader_and_python_overrides(self) -> None:
        with patch.dict(
            os.environ,
            {"LD_PRELOAD": "/tmp/untrusted.so", "PYTHONPATH": "/tmp/untrusted"},
            clear=False,
        ):
            self.adapter.launch(self.profile, self.ready_plan)
        environment = self.calls[0][1]["env"]
        self.assertNotIn("LD_PRELOAD", environment)
        self.assertNotIn("PYTHONPATH", environment)

    def test_rejects_prefix_root_that_resolves_outside_home(self) -> None:
        outside = Path(self.temporary.name) / "outside"
        outside.mkdir()
        (self.home / ".local").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(NexaCompatError):
            self.adapter.launch(self.profile, self.ready_plan)
        self.assertEqual(self.calls, [])

    def test_rejects_excessive_or_invalid_argument_data(self) -> None:
        too_many = UmuWorkloadProfile(
            "sample-workload", "umu-workload", self.executable,
            arguments=tuple("x" for _ in range(129)),
        )
        nul_argument = UmuWorkloadProfile(
            "sample-workload", "umu-workload", self.executable,
            arguments=("bad\x00argument",),
        )
        for profile in (too_many, nul_argument):
            with self.subTest(profile=profile):
                with self.assertRaises(NexaCompatError):
                    self.adapter.launch(profile, self.ready_plan)
        self.assertEqual(self.calls, [])


class SteamProtonAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="nexa-steam-adapter-")
        self.xdg_open = Path(self.temporary.name) / "xdg-open"
        self.xdg_open.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.xdg_open.chmod(0o700)
        self.calls: list[tuple[list[str], dict]] = []

        def runner(command, **kwargs):
            self.calls.append((list(command), kwargs))
            return object()

        self.adapter = SteamProtonAdapter(
            xdg_open_executable=self.xdg_open,
            process_runner=runner,
        )
        self.reference = SteamManagedWorkloadReference(
            profile_id="sample-steam-workload", app_id=570
        )
        self.ready_plan = CompatibilityPlan(
            status="ready",
            backend="steam_proton",
            graphics="vkd3d_proton",
            launch_permitted=True,
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_uses_steam_run_uri_for_the_workload_reference(self) -> None:
        self.adapter.launch(self.reference, self.ready_plan)
        command, options = self.calls[0]
        self.assertEqual(
            command,
            [str(self.xdg_open.resolve()), "steam://run/570"],
        )
        self.assertTrue(options["close_fds"])
        self.assertEqual(options["env"]["PATH"], "/usr/bin:/usr/games:/bin")

    def test_blocked_or_wrong_backend_plan_never_opens_steam_uri(self) -> None:
        blocked = CompatibilityPlan(
            "needs_anti_cheat_verification", "steam_proton", "none", False
        )
        wrong_backend = CompatibilityPlan("ready", "umu_proton", "none", True)
        for plan in (blocked, wrong_backend):
            with self.subTest(plan=plan):
                with self.assertRaises(NexaCompatError):
                    self.adapter.launch(self.reference, plan)
        self.assertEqual(self.calls, [])

    def test_rejects_invalid_profile_ids_and_app_ids(self) -> None:
        invalid_references = (
            SteamManagedWorkloadReference("../escape", 570),
            SteamManagedWorkloadReference("sample-workload", 0),
            SteamManagedWorkloadReference("sample-workload", -1),
            SteamManagedWorkloadReference("sample-workload", 0x1_0000_0000),
            SteamManagedWorkloadReference("sample-workload", True),
            SteamManagedWorkloadReference("sample-workload", "570"),
        )
        for reference in invalid_references:
            with self.subTest(reference=reference):
                with self.assertRaises(NexaCompatError):
                    self.adapter.launch(reference, self.ready_plan)
        self.assertEqual(self.calls, [])

    def test_drops_loader_and_python_environment_overrides(self) -> None:
        with patch.dict(
            os.environ,
            {"LD_PRELOAD": "/tmp/untrusted.so", "PYTHONPATH": "/tmp/untrusted"},
            clear=False,
        ):
            self.adapter.launch(self.reference, self.ready_plan)
        environment = self.calls[0][1]["env"]
        self.assertNotIn("LD_PRELOAD", environment)
        self.assertNotIn("PYTHONPATH", environment)


if __name__ == "__main__":
    unittest.main()
