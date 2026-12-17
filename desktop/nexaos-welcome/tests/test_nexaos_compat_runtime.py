from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from nexaos_compat_runtime import NexaCompatClient, NexaCompatError
from nexaos_runtime_manager import UpstreamRuntimeComponents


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
            response = json.dumps(
                {
                    "protocol_version": 1,
                    "plan": {
                        "status": "ready",
                        "backend": "wine",
                        "graphics": "none",
                        "launch_permitted": True,
                    },
                }
            )
            return SimpleNamespace(returncode=0, stdout=response, stderr="")

        self.process_runner = process_runner
        self.client = NexaCompatClient(self.helper, process_runner=process_runner)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_sends_one_bounded_versioned_request_to_fixed_helper(self) -> None:
        plan = self.client.plan_desktop_application(self.wine)
        self.assertEqual(plan.status, "ready")
        self.assertEqual(plan.backend, "wine")
        self.assertTrue(plan.launch_permitted)
        command, options = self.calls[0]
        self.assertEqual(command, [str(self.helper), "plan"])
        self.assertTrue(options["close_fds"])
        self.assertEqual(options["timeout"], 5.0)
        self.assertEqual(options["env"]["PATH"], "/usr/bin:/usr/games:/bin")
        payload = json.loads(options["input"])
        self.assertEqual(payload["protocol_version"], 1)
        self.assertEqual(payload["request"]["workload"], "windows_application")
        self.assertEqual(payload["inventory"]["backends"][0]["kind"], "wine")

    def test_missing_wine_is_reported_to_policy_core_as_unavailable(self) -> None:
        missing = self.root / "missing-wine"
        self.client.plan_desktop_application(missing)
        payload = json.loads(self.calls[0][1]["input"])
        self.assertEqual(payload["inventory"]["backends"], [])

    def test_refuses_symlinked_or_group_world_writable_helper(self) -> None:
        linked = self.root / "linked-helper"
        linked.symlink_to(self.helper)
        with self.assertRaises(NexaCompatError):
            NexaCompatClient(linked).plan_desktop_application(self.wine)

        self.helper.chmod(0o722)
        with self.assertRaises(NexaCompatError):
            self.client.plan_desktop_application(self.wine)

    def test_refuses_nonzero_exit_invalid_json_and_bad_plan_shape(self) -> None:
        self.client._process_runner = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=2, stdout="", stderr="invalid"
        )
        with self.assertRaises(NexaCompatError):
            self.client.plan_desktop_application(self.wine)

        self.client._process_runner = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0, stdout="not json", stderr=""
        )
        with self.assertRaises(NexaCompatError):
            self.client.plan_desktop_application(self.wine)

        self.client._process_runner = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"protocol_version": 1, "plan": {"launch_permitted": "yes"}}),
            stderr="",
        )
        with self.assertRaises(NexaCompatError):
            self.client.plan_desktop_application(self.wine)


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

    def test_steam_game_defaults_to_anti_cheat_verification_required(self) -> None:
        system = self.root / "system"
        system.mkdir()
        steam = system / "steam"
        steam.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        steam.chmod(0o700)
        wine_system = system / "wine"
        wine_system.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        wine_system.chmod(0o700)
        proton = self.root / "home" / ".steam" / "root" / "compatibilitytools.d" / "Proton-Test"
        proton.mkdir(parents=True)
        entrypoint = proton / "proton"
        entrypoint.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        entrypoint.chmod(0o700)
        (proton / "compatibilitytool.vdf").write_text('"manifest" {}', encoding="utf-8")

        def process_runner(_command, **kwargs):
            payload = json.loads(kwargs["input"])
            self.assertEqual(payload["request"]["anti_cheat"], "unknown")
            self.assertIn("steam_proton", [b["kind"] for b in payload["inventory"]["backends"]])
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({
                    "protocol_version": 1,
                    "plan": {
                        "status": "needs_anti_cheat_verification",
                        "backend": "steam_proton",
                        "graphics": "none",
                        "launch_permitted": False,
                    },
                }),
                stderr="",
            )

        client = NexaCompatClient(self.helper, process_runner=process_runner)
        plan = client.plan_steam_game(
            home=self.root / "home",
            system_path=str(system),
            runtime_components=UpstreamRuntimeComponents(None, None, None),
        )
        self.assertEqual(plan.status, "needs_anti_cheat_verification")
        self.assertFalse(plan.launch_permitted)

    def test_non_steam_planning_uses_the_umu_adapter(self) -> None:
        system = self.root / "system"
        system.mkdir()
        for name in ("umu-run", "wine"):
            executable = system / name
            executable.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
            executable.chmod(0o700)

        def process_runner(_command, **kwargs):
            payload = json.loads(kwargs["input"])
            self.assertEqual(payload["request"]["workload"], "windows_application")
            self.assertEqual(
                [b["kind"] for b in payload["inventory"]["backends"]],
                ["umu_proton"],
            )
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({
                    "protocol_version": 1,
                    "plan": {
                        "status": "ready",
                        "backend": "umu_proton",
                        "graphics": "none",
                        "launch_permitted": True,
                    },
                }),
                stderr="",
            )

        class VerifiedRuntimeManager:
            @staticmethod
            def verified_umu_executable() -> Path:
                return system / "umu-run"

            @staticmethod
            def host_supports_vulkan_13() -> bool:
                return True

        client = NexaCompatClient(self.helper, process_runner=process_runner)
        plan = client.plan_non_steam_game(
            home=self.root / "home", anti_cheat="not_required",
            system_path=str(system),
            runtime_components=UpstreamRuntimeComponents(None, None, "1.4.4-1"),
            runtime_manager=VerifiedRuntimeManager(),
        )
        self.assertEqual(plan.backend, "umu_proton")
        self.assertTrue(plan.launch_permitted)

    def test_generic_windows_workload_uses_one_policy_type_and_ignores_other_launchers(self) -> None:
        system = self.root / "system"
        system.mkdir()
        for name in ("wine", "umu-run", "steam"):
            executable = system / name
            executable.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
            executable.chmod(0o700)

        def process_runner(_command, **kwargs):
            payload = json.loads(kwargs["input"])
            self.assertEqual(payload["request"]["workload"], "windows_application")
            self.assertEqual(
                [item["kind"] for item in payload["inventory"]["backends"]],
                ["wine", "umu_proton"],
            )
            # Wine remains first preference for graphics-independent workloads;
            # UMU is available as an internal Proton fallback when required.
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({
                    "protocol_version": 1,
                    "plan": {
                        "status": "ready",
                        "backend": "wine",
                        "graphics": "none",
                        "launch_permitted": True,
                    },
                }),
                stderr="",
            )

        class VerifiedRuntimeManager:
            @staticmethod
            def verified_umu_executable() -> Path:
                return system / "umu-run"

            @staticmethod
            def host_supports_vulkan_13() -> bool:
                return True

        client = NexaCompatClient(self.helper, process_runner=process_runner)
        plan = client.plan_windows_workload(
            home=self.root / "home",
            anti_cheat="not_required",
            system_path=str(system),
            runtime_components=UpstreamRuntimeComponents(None, None, "1.4.4-1"),
            runtime_manager=VerifiedRuntimeManager(),
        )
        self.assertEqual(plan.backend, "wine")
        self.assertTrue(plan.launch_permitted)

    def test_umu_only_host_gets_a_launchable_generic_windows_plan(self) -> None:
        system = self.root / "system"
        system.mkdir()
        umu = system / "umu-run"
        umu.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        umu.chmod(0o700)

        class VulkanReadyRuntimeManager:
            @staticmethod
            def verified_umu_executable() -> Path:
                return umu

            @staticmethod
            def host_supports_vulkan_13() -> bool:
                return True

        def process_runner(_command, **kwargs):
            payload = json.loads(kwargs["input"])
            self.assertEqual(payload["request"]["workload"], "windows_application")
            self.assertEqual(
                [item["kind"] for item in payload["inventory"]["backends"]],
                ["umu_proton"],
            )
            self.assertTrue(payload["inventory"]["backends"][0]["vkd3d_proton_available"])
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({
                    "protocol_version": 1,
                    "plan": {
                        "status": "ready",
                        "backend": "umu_proton",
                        "graphics": "none",
                        "launch_permitted": True,
                    },
                }),
                stderr="",
            )

        client = NexaCompatClient(self.helper, process_runner=process_runner)
        plan = client.plan_windows_workload(
            home=self.root / "home",
            anti_cheat="not_required",
            system_path=str(system),
            runtime_components=UpstreamRuntimeComponents(None, None, "1.4.4-1"),
            runtime_manager=VulkanReadyRuntimeManager(),
        )
        self.assertEqual(plan.status, "ready")
        self.assertEqual(plan.backend, "umu_proton")
        self.assertTrue(plan.launch_permitted)


    def test_eac_v2_workload_passes_fail_closed_host_and_unknown_publisher_evidence(self) -> None:
        system = self.root / "system"
        system.mkdir()
        umu = system / "umu-run"
        umu.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        umu.chmod(0o700)

        class Runtime:
            @staticmethod
            def verified_umu_executable() -> Path:
                return umu

            @staticmethod
            def host_supports_vulkan_13() -> bool:
                return True

        host = {
            "secure_boot_enabled": "pass",
            "recognized_signing_key": "unknown",
            "kernel_signed_by_recognized_key": "unknown",
            "loaded_modules_signed_by_recognized_key": "unknown",
            "tpm2_enabled": "pass",
            "measured_boot_present": "unknown",
            "iommu_enabled": "pass",
            "iommu_passthrough_disabled": "pass",
            "kernel_lockdown_integrity": "pass",
            "kexec_disabled": "pass",
            "bpf_lsm_active": "pass",
            "systemd_available": "pass",
            "vendor_service_installed": "unknown",
        }

        def process_runner(_command, **kwargs):
            payload = json.loads(kwargs["input"])
            self.assertEqual(
                payload["request"]["anti_cheat"], "easy_anti_cheat_linux_v2"
            )
            self.assertEqual(payload["eac_linux_v2"]["host"], host)
            self.assertEqual(
                payload["eac_linux_v2"]["publisher"], {"unknown": None}
            )
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({
                    "protocol_version": 1,
                    "plan": {
                        "status": "needs_eac_linux_v2_verification",
                        "backend": None,
                        "graphics": None,
                        "launch_permitted": False,
                    },
                }),
                stderr="",
            )

        client = NexaCompatClient(self.helper, process_runner=process_runner)
        plan = client.plan_windows_workload(
            home=self.root / "home",
            anti_cheat="easy_anti_cheat_linux_v2",
            system_path=str(system),
            runtime_components=UpstreamRuntimeComponents(None, None, "1.4.4-1"),
            runtime_manager=Runtime(),
            eac_linux_v2_host=host,
        )
        self.assertEqual(plan.status, "needs_eac_linux_v2_verification")
        self.assertFalse(plan.launch_permitted)

    def test_eac_v2_rejects_incomplete_host_schema_before_policy_execution(self) -> None:
        client = NexaCompatClient(self.helper, process_runner=lambda *_a, **_k: self.fail(
            "An incomplete EAC v2 report must not reach the policy engine."
        ))
        with self.assertRaisesRegex(NexaCompatError, "host-readiness report"):
            client.plan_windows_workload(
                anti_cheat="easy_anti_cheat_linux_v2",
                eac_linux_v2_host={"secure_boot_enabled": "pass"},
                publisher_evidence={"unknown": None},
                home=self.root / "home",
                system_path=str(self.root / "system"),
                runtime_components=UpstreamRuntimeComponents(None, None, "1.4.4-1"),
                runtime_manager=SimpleNamespace(
                    verified_umu_executable=lambda: None,
                    host_supports_vulkan_13=lambda: True,
                ),
            )

    def test_direct3d8_legacy_graphics_requirement_reaches_policy_core(self) -> None:
        system = self.root / "system"
        system.mkdir()
        wine = system / "wine"
        wine.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        wine.chmod(0o700)

        def process_runner(_command, **kwargs):
            payload = json.loads(kwargs["input"])
            self.assertEqual(
                payload["request"]["graphics"],
                "direct3d8_to11",
            )
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({
                    "protocol_version": 1,
                    "plan": {
                        "status": "ready",
                        "backend": "wine",
                        "graphics": "wine_d3d",
                        "launch_permitted": True,
                    },
                }),
                stderr="",
            )

        class WineOnlyRuntimeManager:
            @staticmethod
            def host_supports_dxvk() -> bool:
                return False

        client = NexaCompatClient(self.helper, process_runner=process_runner)
        plan = client.plan_windows_workload(
            home=self.root / "home",
            anti_cheat="not_required",
            graphics="direct3d8_to11",
            system_path=str(system),
            runtime_components=UpstreamRuntimeComponents(None, None, None),
            runtime_manager=WineOnlyRuntimeManager(),
        )
        self.assertEqual(plan.status, "ready")
        self.assertEqual(plan.backend, "wine")
        self.assertEqual(plan.graphics, "wine_d3d")
        self.assertTrue(plan.launch_permitted)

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

    def test_timeout_fails_closed(self) -> None:
        def timeout(*_args, **_kwargs):
            raise subprocess.TimeoutExpired("nexa-compat", 5)

        self.client._process_runner = timeout
        with self.assertRaises(NexaCompatError):
            self.client.plan_desktop_application(self.wine)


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
