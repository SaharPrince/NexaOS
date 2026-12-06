from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nexaos_compat_runtime import CompatibilityPlan, NexaCompatError
from nexaos_compat_launchers import (
    UmuWorkloadProfile,
    SteamManagedWorkloadReference,
    SteamProtonAdapter,
    UmuProtonAdapter,
)


class UmuProtonAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="nexa-umu-adapter-")
        self.home = Path(self.temporary.name) / "home"
        self.home.mkdir()
        self.runtime = Path(self.temporary.name) / "umu-run"
        self.runtime.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.runtime.chmod(0o700)
        self.game = Path(self.temporary.name) / "Workload.exe"
        self.game.write_bytes(b"MZ-test-executable")
        self.calls: list[tuple[list[str], dict]] = []

        def runner(command, **kwargs):
            self.calls.append((list(command), kwargs))
            return object()

        self.adapter = UmuProtonAdapter(
            home=self.home,
            umu_executable=self.runtime,
            process_runner=runner,
        )
        self.profile = NonSteamGameProfile(
            profile_id="sample-game",
            workload_id="umu-sample-game",
            executable=self.game,
            arguments=("-windowed", "--config", "user settings.ini"),
            store="gog",
        )
        self.ready_plan = CompatibilityPlan(
            status="ready",
            backend="umu_proton",
            graphics="dxvk",
            launch_permitted=True,
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_launches_through_umu_with_separate_arguments_and_private_prefix(self) -> None:
        self.adapter.launch(self.profile, self.ready_plan)
        command, options = self.calls[0]
        self.assertEqual(command, [
            str(self.runtime.resolve()), str(self.game.resolve()),
            "-windowed", "--config", "user settings.ini",
        ])
        self.assertEqual(options["cwd"], str(self.game.parent))
        self.assertTrue(options["close_fds"])
        environment = options["env"]
        prefix = Path(environment["WINEPREFIX"])
        self.assertTrue(prefix.is_dir())
        self.assertEqual(environment["GAMEID"], "umu-sample-game")
        self.assertEqual(environment["STORE"], "gog")
        self.assertEqual(environment["HOME"], str(self.home))
        self.assertEqual(environment["PATH"], "/usr/bin:/usr/games:/bin")
        self.assertEqual(prefix.parent.name, "prefixes")
        self.assertEqual(prefix.stat().st_mode & 0o777, 0o700)

    def test_custom_proton_path_is_resolved_and_passed_without_shell_parsing(self) -> None:
        proton = Path(self.temporary.name) / "GE-Proton"
        proton.mkdir()
        profile = NonSteamGameProfile(
            "sample-game", "umu-sample-game", self.game,
            arguments=("argument with spaces",), proton_path=proton,
        )
        self.adapter.launch(profile, self.ready_plan)
        command, options = self.calls[0]
        self.assertEqual(command[-1], "argument with spaces")
        self.assertEqual(options["env"]["PROTONPATH"], str(proton.resolve()))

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

    def test_rejects_path_traversal_invalid_workload_id_and_unsupported_store(self) -> None:
        invalid_profiles = (
            NonSteamGameProfile("../escape", "umu-game", self.game),
            NonSteamGameProfile("sample-game", "../escape", self.game),
            NonSteamGameProfile("sample-game", "umu-game", self.game, store="unknown"),
        )
        for profile in invalid_profiles:
            with self.subTest(profile=profile):
                with self.assertRaises(NexaCompatError):
                    self.adapter.launch(profile, self.ready_plan)
        self.assertEqual(self.calls, [])

    def test_rejects_missing_or_non_exe_game_targets(self) -> None:
        missing = NonSteamGameProfile(
            "missing-game", "umu-missing", self.game.with_name("missing.exe")
        )
        not_exe = Path(self.temporary.name) / "workload.bin"
        not_exe.write_bytes(b"game")
        wrong_type = NonSteamGameProfile("wrong-type", "umu-wrong", not_exe)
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
        too_many = NonSteamGameProfile(
            "sample-game", "umu-game", self.game,
            arguments=tuple("x" for _ in range(129)),
        )
        nul_argument = NonSteamGameProfile(
            "sample-game", "umu-game", self.game, arguments=("bad\x00argument",)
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
        self.profile = SteamGameProfile(profile_id="sample-steam-game", app_id=570)
        self.ready_plan = CompatibilityPlan(
            status="ready",
            backend="steam_proton",
            graphics="vkd3d_proton",
            launch_permitted=True,
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_uses_steam_run_uri_for_the_profile_app_id(self) -> None:
        self.adapter.launch(self.profile, self.ready_plan)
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
                    self.adapter.launch(self.profile, plan)
        self.assertEqual(self.calls, [])

    def test_rejects_invalid_profile_ids_and_app_ids(self) -> None:
        invalid_profiles = (
            SteamGameProfile("../escape", 570),
            SteamGameProfile("sample-game", 0),
            SteamGameProfile("sample-game", -1),
            SteamGameProfile("sample-game", 0x1_0000_0000),
            SteamGameProfile("sample-game", True),
            SteamGameProfile("sample-game", "570"),
        )
        for profile in invalid_profiles:
            with self.subTest(profile=profile):
                with self.assertRaises(NexaCompatError):
                    self.adapter.launch(profile, self.ready_plan)
        self.assertEqual(self.calls, [])

    def test_drops_loader_and_python_environment_overrides(self) -> None:
        with patch.dict(
            os.environ,
            {"LD_PRELOAD": "/tmp/untrusted.so", "PYTHONPATH": "/tmp/untrusted"},
            clear=False,
        ):
            self.adapter.launch(self.profile, self.ready_plan)
        environment = self.calls[0][1]["env"]
        self.assertNotIn("LD_PRELOAD", environment)
        self.assertNotIn("PYTHONPATH", environment)


if __name__ == "__main__":
    unittest.main()
