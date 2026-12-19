from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from nexaos_compat_runtime import (
    NexaCompatClient,
    NexaCompatError,
    load_windows_runtime_profile,
)
from nexaos_runtime_manager import UpstreamRuntimeComponents


def _ready_execution_plan() -> dict[str, object]:
    return {
        "decision": "ready",
        "backend": "wine",
        "runtime_version": "11.0",
        "graphics": "none",
        "graphics_version": None,
        "selected_gpu": None,
        "prefix_plan": {
            "directory_name": "app-sample-app-x86_64-wine-11-0",
            "scope": "per_application_backend_and_architecture",
        },
        "wow64": True,
        "ntsync_device_accessible": True,
        "ntsync_preferred": True,
        "vkd3d_no_descriptor_heap": False,
        "lazy_prefix_creation": True,
        "shared_read_only_runtime_bundle": True,
        "isolation_required": True,
        "sha256_verified": True,
        "resource_class": "balanced",
        "reasons": [],
    }


class NexaCompatClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="nexa-compat-client-")
        self.root = Path(self.temporary.name)
        self.helper = self.root / "nexa-compat"
        self.helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.helper.chmod(0o700)
        self.wine = self.root / "wine"
        self.wine.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.wine.chmod(0o700)
        self.calls: list[tuple[list[str], dict]] = []

        def process_runner(command, **kwargs):
            self.calls.append((list(command), kwargs))
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(_ready_execution_plan()),
                stderr="",
            )

        self.process_runner = process_runner
        self.client = NexaCompatClient(self.helper, process_runner=process_runner)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_service_planner_receives_only_signed_catalogue_selector(self) -> None:
        plan = self.client.plan_execution_profile("sample-app", "1.2.0")
        self.assertEqual(plan.status, "ready")
        self.assertEqual(plan.backend, "wine")
        self.assertEqual(plan.runtime_version, "11.0")
        self.assertEqual(plan.prefix_directory, "app-sample-app-x86_64-wine-11-0")
        self.assertTrue(plan.launch_permitted)
        self.assertTrue(plan.sha256_verified)
        self.assertTrue(plan.isolation_required)
        command, options = self.calls[0]
        self.assertEqual(command, [str(self.helper), "plan-execution", "sample-app", "1.2.0"])
        self.assertNotIn("input", options)
        self.assertTrue(options["close_fds"])
        self.assertEqual(options["timeout"], 5.0)
        self.assertEqual(options["env"]["PATH"], "/usr/bin:/usr/games:/bin")

    def test_blocked_plan_is_returned_as_data_and_never_authorizes_launch(self) -> None:
        blocked = _ready_execution_plan()
        blocked.update({
            "decision": "blocked_kernel_mode_driver",
            "backend": None,
            "runtime_version": None,
            "prefix_plan": None,
            "sha256_verified": False,
            "isolation_required": True,
        })
        self.client._process_runner = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=3, stdout=json.dumps(blocked), stderr="blocked"
        )
        plan = self.client.plan_execution_profile("sample-app")
        self.assertEqual(plan.status, "blocked_kernel_mode_driver")
        self.assertFalse(plan.launch_permitted)
        self.assertFalse(plan.sha256_verified)

    def test_service_planner_rejects_invalid_exit_json_schema_and_exit_mismatch(self) -> None:
        self.client._process_runner = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=2, stdout="", stderr="service unavailable"
        )
        with self.assertRaisesRegex(NexaCompatError, "did not return"):
            self.client.plan_execution_profile("sample-app")

        self.client._process_runner = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0, stdout="not json", stderr=""
        )
        with self.assertRaisesRegex(NexaCompatError, "invalid execution-plan JSON"):
            self.client.plan_execution_profile("sample-app")

        malformed = _ready_execution_plan()
        malformed["backend"] = []
        self.client._process_runner = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0, stdout=json.dumps(malformed), stderr=""
        )
        with self.assertRaisesRegex(NexaCompatError, "invalid execution-plan fields"):
            self.client.plan_execution_profile("sample-app")

        blocked = _ready_execution_plan()
        blocked["decision"] = "blocked_kernel_mode_driver"
        blocked["backend"] = None
        blocked["prefix_plan"] = None
        self.client._process_runner = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0, stdout=json.dumps(blocked), stderr=""
        )
        with self.assertRaisesRegex(NexaCompatError, "exit status disagrees"):
            self.client.plan_execution_profile("sample-app")

    def test_service_planner_refuses_symlinked_or_group_world_writable_helper(self) -> None:
        linked = self.root / "linked-helper"
        linked.symlink_to(self.helper)
        with self.assertRaises(NexaCompatError):
            NexaCompatClient(linked).plan_execution_profile("sample-app")

        self.helper.chmod(0o722)
        with self.assertRaises(NexaCompatError):
            self.client.plan_execution_profile("sample-app")

    def test_local_runtime_inventory_and_user_profile_cannot_authorize_launch(self) -> None:
        with self.assertRaisesRegex(NexaCompatError, "signed NexaCompat application profile"):
            self.client.plan_windows_workload(
                anti_cheat="not_required",
                graphics="none",
                runtime_manager=SimpleNamespace(probe_ntsync_accessible=lambda: True),
            )
        with self.assertRaisesRegex(NexaCompatError, "signed NexaCompat execution profile"):
            self.client._run_plan(
                "windows_application",
                "none",
                "not_required",
                [{"kind": "wine", "sha256_verified": True}],
            )
        self.assertEqual(self.calls, [])

    def test_profile_selection_calls_service_without_sending_user_policy(self) -> None:
        selected = SimpleNamespace(app_id="sample-app")
        plan = self.client.plan_windows_workload(
            runtime_profile=selected,
            anti_cheat="kernel_mode_driver_required",
            graphics="direct3d12",
            eac_linux_v2_host={"secure_boot_enabled": "pass"},
        )
        self.assertTrue(plan.launch_permitted)
        command, options = self.calls[-1]
        self.assertEqual(command, [str(self.helper), "plan-execution", "sample-app"])
        self.assertNotIn("input", options)

    def _write_runtime_profile(
        self,
        *,
        anti_cheat: str = "none",
        arch: str = "x86_64",
        use_bubblewrap: bool = True,
        strict_sha256: bool = True,
    ) -> Path:
        profile = self.root / "sample-app.toml"
        profile.write_text(
            f"""schema_version = 1

[app]
id = "sample-app"
name = "Example App"
executable = 'C:\\Program Files\\Example\\app.exe'
arch = "{arch}"
category = "app"
anti_cheat = "{anti_cheat}"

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
low_igpu_fallback = "no_descriptor_heap"
software_fallback = "llvmpipe"

[dependencies]
wine_mono = true
vc_redist = ["2015-2022-x64"]
fonts = ["corefonts"]

[isolation]
prefix_mode = "per_app"
use_bubblewrap = {str(use_bubblewrap).lower()}
strict_sha256 = {str(strict_sha256).lower()}
""",
            encoding="utf-8",
        )
        profile.chmod(0o600)
        return profile

    def test_loads_strict_per_app_profile_into_core_policy_contract(self) -> None:
        selected = self._write_runtime_profile()
        profile = load_windows_runtime_profile(
            selected,
            expected_app_id="sample-app",
            expected_architecture="x64",
        )
        self.assertEqual(profile.app_id, "sample-app")
        self.assertEqual(profile.category, "app")
        self.assertEqual(profile.core_policy["category"], "application")
        self.assertEqual(profile.core_policy["preferred"], "auto")
        self.assertEqual(profile.core_policy["software_fallback"], "llvm_pipe")
        self.assertEqual(profile.core_policy["low_igpu_fallback"], "no_descriptor_heap")
        self.assertEqual(profile.dependencies["vc_redist"], ["2015-2022-x64"])
        self.assertTrue(profile.strict_sha256)
        self.assertTrue(profile.use_bubblewrap)

    def test_profile_never_self_asserts_publisher_enablement(self) -> None:
        selected = self._write_runtime_profile(anti_cheat="eac_v1")
        profile = load_windows_runtime_profile(selected, expected_app_id="sample-app")
        self.assertEqual(profile.anti_cheat, "publisher_enablement_required")

        selected = self._write_runtime_profile(anti_cheat="battleye")
        profile = load_windows_runtime_profile(selected, expected_app_id="sample-app")
        self.assertEqual(profile.anti_cheat, "publisher_enablement_required")

        selected = self._write_runtime_profile(anti_cheat="windows_kernel_only")
        profile = load_windows_runtime_profile(selected, expected_app_id="sample-app")
        self.assertEqual(profile.anti_cheat, "kernel_mode_driver_required")

        selected = self._write_runtime_profile(anti_cheat="eac_v2")
        profile = load_windows_runtime_profile(selected, expected_app_id="sample-app")
        self.assertEqual(profile.anti_cheat, "easy_anti_cheat_linux_v2")

    def test_profile_rejects_untrusted_permissions_symlinks_and_schema_downgrades(self) -> None:
        selected = self._write_runtime_profile()
        selected.chmod(0o622)
        with self.assertRaisesRegex(NexaCompatError, "owned by you"):
            load_windows_runtime_profile(selected, expected_app_id="sample-app")

        selected = self._write_runtime_profile()
        link = self.root / "profile-link.toml"
        link.symlink_to(selected)
        with self.assertRaises(NexaCompatError):
            load_windows_runtime_profile(link, expected_app_id="sample-app")

        selected = self._write_runtime_profile(use_bubblewrap=False)
        with self.assertRaisesRegex(NexaCompatError, "per-app prefixes"):
            load_windows_runtime_profile(selected, expected_app_id="sample-app")

        selected = self._write_runtime_profile(strict_sha256=False)
        with self.assertRaisesRegex(NexaCompatError, "SHA-256"):
            load_windows_runtime_profile(selected, expected_app_id="sample-app")

    def test_profile_rejects_wrong_app_arch_and_unknown_fields(self) -> None:
        selected = self._write_runtime_profile()
        with self.assertRaisesRegex(NexaCompatError, "does not match"):
            load_windows_runtime_profile(
                selected,
                expected_app_id="another-app",
                expected_architecture="x64",
            )
        with self.assertRaisesRegex(NexaCompatError, "architecture"):
            load_windows_runtime_profile(
                selected,
                expected_app_id="sample-app",
                expected_architecture="x86",
            )

        text = selected.read_text(encoding="utf-8") + "\n[unexpected]\nrun = 'untrusted'\n"
        selected.write_text(text, encoding="utf-8")
        selected.chmod(0o600)
        with self.assertRaisesRegex(NexaCompatError, "top-level"):
            load_windows_runtime_profile(selected, expected_app_id="sample-app")

    def test_discovers_steam_proton_only_with_a_complete_tool_manifest(self) -> None:
        system = self.root / "system"
        system.mkdir()
        steam = system / "steam"
        steam.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        steam.chmod(0o700)
        wine_system = system / "wine"
        wine_system.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        wine_system.chmod(0o700)

        steam_root = self.root / "home" / ".local" / "share" / "Steam"
        proton = steam_root / "compatibilitytools.d" / "Proton-Test"
        proton.mkdir(parents=True)
        entrypoint = proton / "proton"
        entrypoint.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        entrypoint.chmod(0o700)
        (proton / "toolmanifest.vdf").write_text('"manifest" {}', encoding="utf-8")

        inventory = NexaCompatClient.detect_runtime_inventory(
            self.root / "home",
            str(system),
            UpstreamRuntimeComponents(None, None, None),
        )
        self.assertEqual(
            [backend["kind"] for backend in inventory],
            ["wine", "steam_proton"],
        )

    def test_steam_without_a_proton_tool_is_not_reported_as_game_ready(self) -> None:
        system = self.root / "system"
        system.mkdir()
        steam = system / "steam"
        steam.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        steam.chmod(0o700)
        inventory = NexaCompatClient.detect_runtime_inventory(
            self.root / "home",
            str(system),
            UpstreamRuntimeComponents(None, None, None),
        )
        self.assertNotIn("steam_proton", [backend["kind"] for backend in inventory])

    def test_detects_only_the_integrated_umu_execution_adapter(self) -> None:
        system = self.root / "system"
        system.mkdir()
        for name in ("umu-run", "wine"):
            executable = system / name
            executable.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
            executable.chmod(0o700)
        class VerifiedRuntimeManager:
            @staticmethod
            def verified_umu_executable() -> Path:
                return system / "umu-run"

            @staticmethod
            def host_supports_vulkan_13() -> bool:
                return False

        inventory = NexaCompatClient.detect_runtime_inventory(
            self.root / "home",
            str(system),
            UpstreamRuntimeComponents(None, None, "1.4.4-1"),
            VerifiedRuntimeManager(),
        )
        self.assertEqual(
            [backend["kind"] for backend in inventory],
            ["wine", "umu_proton"],
        )

    def test_legacy_launcher_aliases_fail_closed_without_signed_profile(self) -> None:
        for operation in (
            lambda: self.client.plan_desktop_application(self.wine),
            lambda: self.client.plan_steam_game(),
            lambda: self.client.plan_non_steam_game(),
        ):
            with self.subTest(operation=operation), self.assertRaises(NexaCompatError):
                operation()
        self.assertEqual(self.calls, [])

    def test_graphics_inventory_requires_verified_host_vulkan_capability(self) -> None:
        system = self.root / "system"
        system.mkdir()
        wine = system / "wine"
        wine.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        wine.chmod(0o700)
        components = UpstreamRuntimeComponents("10.4.1", "3.2", "1.4.4-1")

        class FakeRuntimeManager:
            def __init__(self, supported: bool) -> None:
                self.supported = supported

            def host_supports_dxvk(self) -> bool:
                return self.supported

        unsupported = NexaCompatClient.detect_runtime_inventory(
            self.root / "home",
            str(system),
            components,
            FakeRuntimeManager(False),
        )
        self.assertEqual(len(unsupported), 1)
        self.assertTrue(unsupported[0]["wine_d3d_available"])
        self.assertFalse(unsupported[0]["dxvk_available"])
        self.assertFalse(unsupported[0]["vkd3d_proton_available"])

        supported = NexaCompatClient.detect_runtime_inventory(
            self.root / "home",
            str(system),
            components,
            FakeRuntimeManager(True),
        )
        self.assertTrue(supported[0]["dxvk_available"])
        self.assertTrue(supported[0]["vkd3d_proton_available"])

    def test_vkd3d_is_not_advertised_without_verified_payload(self) -> None:
        system = self.root / "system"
        system.mkdir()
        wine = system / "wine"
        wine.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        wine.chmod(0o700)

        class VulkanReadyManager:
            @staticmethod
            def host_supports_dxvk() -> bool:
                return True

        inventory = NexaCompatClient.detect_runtime_inventory(
            self.root / "home",
            str(system),
            UpstreamRuntimeComponents("10.4.1", None, "1.4.4-1"),
            VulkanReadyManager(),
        )
        self.assertTrue(inventory[0]["dxvk_available"])
        self.assertFalse(inventory[0]["vkd3d_proton_available"])

    def test_execution_planner_timeout_fails_closed(self) -> None:
        def timeout(*_args, **_kwargs):
            raise subprocess.TimeoutExpired("nexa-compatctl", 5)

        self.client._process_runner = timeout
        with self.assertRaisesRegex(NexaCompatError, "timed out"):
            self.client.plan_execution_profile("sample-app")

    def test_assesses_pe_api_requirements_against_exact_runtime_evidence(self) -> None:
        evidence = [{
            "family": "common_controls",
            "status": "available",
            "runtime": "wine",
            "runtime_version": "11.0",
            "architecture": "x86_64",
            "evidence_ref": "ci://windows-compat/run/123",
        }]

        def process_runner(command, **kwargs):
            self.assertEqual(command, [str(self.helper), "assess-profile"])
            payload = json.loads(kwargs["input"])
            self.assertEqual(payload["protocol_version"], 1)
            self.assertEqual(payload["profile"]["required"], ["common_controls"])
            self.assertEqual(payload["profile"]["target"], {
                "runtime": "wine",
                "runtime_version": "11.0",
                "architecture": "x86_64",
            })
            self.assertEqual(payload["evidence"], evidence)
            self.assertTrue(kwargs["close_fds"])
            self.assertEqual(kwargs["timeout"], 5.0)
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({
                    "protocol_version": 1,
                    "assessment": {
                        "state": "fully_covered",
                        "covered": ["common_controls"],
                        "partial": [],
                        "unavailable": [],
                        "unverified": [],
                    },
                }),
                stderr="",
            )

        client = NexaCompatClient(self.helper, process_runner=process_runner)
        assessment = client.assess_windows_api_profile(
            required_families=["common_controls"],
            runtime="wine",
            runtime_version="11.0",
            architecture="x86_64",
            evidence=evidence,
        )
        self.assertEqual(assessment.state, "fully_covered")
        self.assertEqual(assessment.covered, ("common_controls",))
        self.assertEqual(assessment.unverified, ())

    def test_missing_api_evidence_is_preserved_as_unverified(self) -> None:
        def process_runner(_command, **kwargs):
            payload = json.loads(kwargs["input"])
            self.assertEqual(payload["evidence"], [])
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({
                    "protocol_version": 1,
                    "assessment": {
                        "state": "unverified",
                        "covered": [],
                        "partial": [],
                        "unavailable": [],
                        "unverified": payload["profile"]["required"],
                    },
                }),
                stderr="",
            )

        client = NexaCompatClient(self.helper, process_runner=process_runner)
        assessment = client.assess_windows_api_profile(
            required_families=["media_foundation", "webview2_loader"],
            runtime="umu_proton",
            runtime_version="UMU-Proton-11.0-2e",
            architecture="x86_64",
        )
        self.assertEqual(assessment.state, "unverified")
        self.assertEqual(
            assessment.unverified,
            ("media_foundation", "webview2_loader"),
        )

    def test_api_profile_rejects_invalid_family_and_malformed_evidence_before_execution(self) -> None:
        client = NexaCompatClient(
            self.helper,
            process_runner=lambda *_args, **_kwargs: self.fail(
                "Invalid evidence must be rejected before the policy process starts."
            ),
        )
        with self.assertRaisesRegex(NexaCompatError, "family identifier"):
            client.assess_windows_api_profile(
                required_families=["../unknown"],
                runtime="wine",
                runtime_version="11.0",
                architecture="x86_64",
            )
        with self.assertRaisesRegex(NexaCompatError, "evidence record"):
            client.assess_windows_api_profile(
                required_families=["cng"],
                runtime="wine",
                runtime_version="11.0",
                architecture="x86_64",
                evidence=[{
                    "family": "cng",
                    "status": [],
                    "runtime": "wine",
                    "runtime_version": "11.0",
                    "architecture": "x86_64",
                    "evidence_ref": "ci://bad",
                }],
            )

    def test_api_evidence_assessment_timeout_fails_closed(self) -> None:
        def timeout(*_args, **_kwargs):
            raise subprocess.TimeoutExpired("nexa-compat", 5)

        client = NexaCompatClient(self.helper, process_runner=timeout)
        with self.assertRaisesRegex(NexaCompatError, "assessment timed out"):
            client.assess_windows_api_profile(
                required_families=["cng"],
                runtime="wine",
                runtime_version="11.0",
                architecture="x86_64",
            )


if __name__ == "__main__":
    unittest.main()
