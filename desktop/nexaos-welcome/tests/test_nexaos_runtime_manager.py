from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from nexaos_runtime_manager import (
    APT_GET,
    DPKG,
    DPKG_QUERY,
    ENV,
    PKEXEC,
    REQUIRED_PACKAGES,
    RUNTIME_REPAIR_HELPER,
    NexaRuntimeManager,
    RuntimeProvisionError,
    UpstreamRuntimeComponents,
)


class FakePackageRunner:
    def __init__(self, *, missing: set[str] | None = None, architecture: str = "amd64",
                 foreign_architectures: tuple[str, ...] = ("i386",),
                 fail_update: bool = False, fail_install: bool = False,
                 incomplete_install: bool = False) -> None:
        self.missing = set(missing or ())
        self.architecture = architecture
        self.foreign_architectures = set(foreign_architectures)
        self.fail_update = fail_update
        self.fail_install = fail_install
        self.incomplete_install = incomplete_install
        self.commands: list[list[str]] = []
        self.install_attempted = False

    def __call__(self, command, **_kwargs):
        command = list(command)
        self.commands.append(command)
        executable = command[0]

        if executable == str(DPKG) and command[1:] == ["--print-architecture"]:
            return SimpleNamespace(returncode=0, stdout=self.architecture, stderr="")
        if executable == str(DPKG) and command[1:] == ["--print-foreign-architectures"]:
            return SimpleNamespace(
                returncode=0,
                stdout="".join(f"{item}\n" for item in sorted(self.foreign_architectures)),
                stderr="",
            )
        if executable == str(DPKG) and command[1:] == ["--add-architecture", "i386"]:
            self.foreign_architectures.add("i386")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if executable == str(DPKG_QUERY):
            package = command[-1]
            installed = package not in self.missing
            if self.install_attempted and not self.incomplete_install:
                installed = True
            return SimpleNamespace(
                returncode=0 if installed else 1,
                stdout="install ok installed" if installed else "",
                stderr="",
            )
        if executable == str(APT_GET) and command[1:] == ["update"]:
            return SimpleNamespace(
                returncode=1 if self.fail_update else 0, stdout="", stderr="apt update"
            )
        if executable == str(APT_GET) and command[1] == "install":
            self.install_attempted = True
            return SimpleNamespace(
                returncode=1 if self.fail_install else 0,
                stdout="", stderr="apt install",
            )
        if executable == str(PKEXEC):
            # The final argv after pkexec/env is still fixed by the manager.
            inner = command[3:]
            if inner and inner[0] == str(DPKG) and inner[1:] == ["--add-architecture", "i386"]:
                self.foreign_architectures.add("i386")
            if inner and inner[0] == str(APT_GET) and inner[1:] == ["update"]:
                return SimpleNamespace(
                    returncode=1 if self.fail_update else 0, stdout="", stderr="apt update"
                )
            if inner and inner[0] == str(APT_GET) and inner[1] == "install":
                self.install_attempted = True
                return SimpleNamespace(
                    returncode=1 if self.fail_install else 0,
                    stdout="", stderr="apt install",
                )
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")


class NexaRuntimeManagerTests(unittest.TestCase):
    def manager(self, runner: FakePackageRunner, *, uid: int = 0) -> NexaRuntimeManager:
        return NexaRuntimeManager(
            process_runner=runner,
            effective_uid=lambda: uid,
            trusted_program=lambda _path: True,
            timeout_seconds=30,
        )

    def test_already_complete_stack_needs_no_privileged_changes(self) -> None:
        runner = FakePackageRunner()
        report = self.manager(runner).ensure_ready()
        self.assertEqual(report.missing, ())
        self.assertFalse(report.changed_system)
        self.assertFalse(
            any(command[0] in {str(PKEXEC), str(APT_GET)} for command in runner.commands)
        )
        self.assertEqual(len(report.installed), len(REQUIRED_PACKAGES))

    def test_missing_components_are_installed_from_fixed_apt_allowlist(self) -> None:
        missing = {"wine32:i386", "dxvk-wine32:i386"}
        runner = FakePackageRunner(missing=missing)
        report = self.manager(runner).ensure_ready()
        self.assertEqual(report.missing, ())
        self.assertTrue(report.changed_system)
        apt_commands = [command for command in runner.commands if command[0] == str(APT_GET)]
        self.assertEqual(apt_commands[0], [str(APT_GET), "update"])
        install = apt_commands[1]
        self.assertEqual(install[:4], [str(APT_GET), "install", "--yes", "--no-install-recommends"])
        self.assertEqual(set(install[4:]), missing)
        self.assertTrue(all("shell" not in command for command in runner.commands))

    def test_i386_support_is_enabled_before_installing_32_bit_components(self) -> None:
        runner = FakePackageRunner(
            missing={"wine32:i386", "libvulkan1:i386"},
            foreign_architectures=(),
        )
        report = self.manager(runner).ensure_ready()
        self.assertEqual(report.missing, ())
        add_arch = [command for command in runner.commands if "--add-architecture" in command]
        self.assertEqual(len(add_arch), 1)
        self.assertEqual(add_arch[0][-2:], ["--add-architecture", "i386"])

    def test_unsupported_system_architecture_fails_before_install(self) -> None:
        runner = FakePackageRunner(architecture="arm64")
        with self.assertRaisesRegex(RuntimeProvisionError, "amd64 only"):
            self.manager(runner).ensure_ready()
        self.assertFalse(any(str(APT_GET) in command for command in runner.commands))

    def test_apt_metadata_failure_does_not_start_install(self) -> None:
        runner = FakePackageRunner(missing={"wine"}, fail_update=True)
        with self.assertRaisesRegex(RuntimeProvisionError, "signed Debian package metadata"):
            self.manager(runner).ensure_ready()
        self.assertFalse(any(command[:2] == [str(APT_GET), "install"] for command in runner.commands))

    def test_cancelled_authorization_stops_provisioning(self) -> None:
        class DeniedRunner(FakePackageRunner):
            def __call__(self, command, **kwargs):
                if list(command)[0] == str(PKEXEC):
                    self.commands.append(list(command))
                    return SimpleNamespace(returncode=126, stdout="", stderr="authorization cancelled")
                return super().__call__(command, **kwargs)

        runner = DeniedRunner(missing={"wine"})
        manager = self.manager(runner, uid=1000)
        with self.assertRaises(RuntimeProvisionError):
            manager.ensure_ready()
        self.assertTrue(any(command[0] == str(PKEXEC) for command in runner.commands))
        self.assertFalse(any(command[0] == str(APT_GET) for command in runner.commands))

    def test_incomplete_package_install_is_not_reported_ready(self) -> None:
        runner = FakePackageRunner(missing={"wine", "dxvk"}, incomplete_install=True)
        with self.assertRaisesRegex(RuntimeProvisionError, "without verifying every required package"):
            self.manager(runner).ensure_ready()

    def test_inspection_is_read_only(self) -> None:
        runner = FakePackageRunner(missing={"wine"})
        report = self.manager(runner).inspect()
        self.assertIn("wine", report.missing)
        self.assertFalse(report.changed_system)
        self.assertFalse(any(str(APT_GET) in command for command in runner.commands))

    def test_pinned_vkd3d_and_umu_are_verified_before_inventory_use(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexa-runtime-components-") as directory:
            root = Path(directory) / "wine"
            runtime = root / "vkd3d-proton" / "vkd3d-proton-3.2"
            runtime.mkdir(parents=True)
            for relative in (
                "setup_vkd3d_proton.sh",
                "x64/d3d12.dll",
                "x64/d3d12core.dll",
                "x86/d3d12.dll",
                "x86/d3d12core.dll",
            ):
                payload = runtime / relative
                payload.parent.mkdir(parents=True, exist_ok=True)
                payload.write_bytes(b"verified component fixture")
            (runtime / "setup_vkd3d_proton.sh").chmod(0o700)

            mono_directory = root / "mono"
            mono_directory.mkdir(parents=True)
            mono_payload = mono_directory / "wine-mono-10.4.1-x86.msi"
            mono_bytes = b"pinned wine mono test fixture"
            mono_payload.write_bytes(mono_bytes)

            umu = Path(directory) / "umu-run"
            umu.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
            umu.chmod(0o700)

            def package_runner(command, **_kwargs):
                if command[0] == str(DPKG_QUERY):
                    return SimpleNamespace(
                        returncode=0,
                        stdout="install ok installed\t1.4.4-1\tamd64",
                        stderr="",
                    )
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with patch("nexaos_runtime_manager.WINE_MONO_SIZE", len(mono_bytes)), patch(
                "nexaos_runtime_manager.WINE_MONO_SHA256", hashlib.sha256(mono_bytes).hexdigest()
            ):
                manager = NexaRuntimeManager(
                    process_runner=package_runner,
                    trusted_program=lambda _path: True,
                    trusted_artifact=lambda path: path.exists() and not path.is_symlink(),
                    wine_root=root,
                    umu_executable=umu,
                )
                components = manager.inspect_upstream_components()
                self.assertTrue(components.wine_mono_available)
                self.assertEqual(components.wine_mono_version, "10.4.1")
                original = mono_payload.stat()
                mono_payload.write_bytes(b"X" * len(mono_bytes))
                os.utime(
                    mono_payload,
                    ns=(original.st_atime_ns, original.st_mtime_ns),
                )
                corrupted = manager.inspect_upstream_components()
                self.assertFalse(corrupted.wine_mono_available)
            self.assertTrue(components.vkd3d_proton_available)
            self.assertEqual(components.vkd3d_proton_version, "3.2")
            self.assertTrue(components.umu_available)
            self.assertEqual(components.umu_version, "1.4.4-1")
            self.assertEqual(manager.verified_umu_executable(), umu)

    def test_incomplete_vkd3d_payload_is_not_reported_available(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexa-runtime-incomplete-") as directory:
            root = Path(directory) / "wine"
            runtime = root / "vkd3d-proton" / "vkd3d-proton-3.2"
            runtime.mkdir(parents=True)
            (runtime / "setup_vkd3d_proton.sh").write_text("#!/bin/sh\\n", encoding="utf-8")
            (runtime / "setup_vkd3d_proton.sh").chmod(0o700)
            umu = Path(directory) / "umu-run"
            umu.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
            umu.chmod(0o700)
            manager = NexaRuntimeManager(
                process_runner=lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=1, stdout="", stderr=""
                ),
                trusted_program=lambda _path: True,
                trusted_artifact=lambda path: path.exists() and not path.is_symlink(),
                wine_root=root,
                umu_executable=umu,
            )
            components = manager.inspect_upstream_components()
            self.assertFalse(components.vkd3d_proton_available)
            self.assertFalse(components.umu_available)

    def test_vulkan_13_api_version_is_recognized_for_dxvk(self) -> None:
        manager = NexaRuntimeManager(
            process_runner=lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0,
                stdout="Vulkan Instance Version: 1.3.280\\napiVersion = 1.3.280\\n",
                stderr="",
            ),
            trusted_program=lambda _path: True,
        )
        manager._installed_packages = lambda: REQUIRED_PACKAGES

        self.assertTrue(manager.host_supports_dxvk())

    def test_umu_graphics_requires_vulkan_but_not_the_debian_dxvk_packages(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexa-umu-vulkan-") as directory:
            root = Path(directory) / "wine"
            root.mkdir()
            umu = Path(directory) / "umu-run"
            umu.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
            umu.chmod(0o700)

            def package_runner(command, **_kwargs):
                if command[0] == str(DPKG_QUERY):
                    return SimpleNamespace(
                        returncode=0,
                        stdout="install ok installed\\t1.4.4-1\\tamd64",
                        stderr="",
                    )
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            manager = NexaRuntimeManager(
                process_runner=package_runner,
                trusted_program=lambda _path: True,
                trusted_artifact=lambda path: path.exists() and not path.is_symlink(),
                wine_root=root,
                umu_executable=umu,
            )
            manager.host_supports_vulkan_13 = lambda: True
            self.assertTrue(manager.host_supports_umu_graphics())

            manager.host_supports_vulkan_13 = lambda: False
            self.assertFalse(manager.host_supports_umu_graphics())

    def test_vulkan_versions_below_13_do_not_enable_dxvk(self) -> None:
        manager = NexaRuntimeManager(
            process_runner=lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0,
                stdout="apiVersion = 1.2.203\\n",
                stderr="",
            ),
            trusted_program=lambda _path: True,
        )
        manager._installed_packages = lambda: REQUIRED_PACKAGES

        self.assertFalse(manager.host_supports_dxvk())

    def test_missing_upstream_components_use_only_fixed_repair_identifiers(self) -> None:
        runner = FakePackageRunner()
        manager = self.manager(runner)
        states = iter((
            UpstreamRuntimeComponents(None, "3.2", None),
            UpstreamRuntimeComponents("10.4.1", "3.2", "1.4.4-1"),
        ))
        manager.inspect_upstream_components = lambda: next(states)

        verified = manager.ensure_all_components_ready()

        self.assertEqual(verified.wine_mono_version, "10.4.1")
        self.assertEqual(verified.vkd3d_proton_version, "3.2")
        self.assertEqual(verified.umu_version, "1.4.4-1")
        helper_calls = [
            command for command in runner.commands
            if command[0] == str(RUNTIME_REPAIR_HELPER)
        ]
        self.assertEqual(helper_calls, [[str(RUNTIME_REPAIR_HELPER), "wine-mono", "umu"]])

    def test_complete_upstream_stack_does_not_request_privileged_repair(self) -> None:
        runner = FakePackageRunner()
        manager = self.manager(runner)
        manager.inspect_upstream_components = lambda: UpstreamRuntimeComponents(
            "10.4.1", "3.2", "1.4.4-1"
        )

        result = manager.ensure_all_components_ready()

        self.assertTrue(result.wine_mono_available)
        self.assertTrue(result.vkd3d_proton_available)
        self.assertTrue(result.umu_available)
        self.assertFalse(any(
            command[0] in {str(PKEXEC), str(RUNTIME_REPAIR_HELPER)}
            for command in runner.commands
        ))

    def test_failed_upstream_repair_never_reports_runtime_ready(self) -> None:
        class FailedRepairRunner(FakePackageRunner):
            def __call__(self, command, **kwargs):
                if list(command)[0] == str(RUNTIME_REPAIR_HELPER):
                    self.commands.append(list(command))
                    return SimpleNamespace(returncode=1, stdout="", stderr="repair failed")
                return super().__call__(command, **kwargs)

        runner = FailedRepairRunner()
        manager = self.manager(runner)
        manager.inspect_upstream_components = lambda: UpstreamRuntimeComponents(
            None, None, None
        )

        with self.assertRaisesRegex(RuntimeProvisionError, "could not repair"):
            manager.ensure_all_components_ready()

    def test_repair_that_does_not_restore_every_component_fails_verification(self) -> None:
        runner = FakePackageRunner()
        manager = self.manager(runner)
        manager.inspect_upstream_components = lambda: UpstreamRuntimeComponents(
            None, "3.2", "1.4.4-1"
        )

        with self.assertRaisesRegex(RuntimeProvisionError, "without verifying: Wine Mono"):
            manager.ensure_all_components_ready()

    def test_unprivileged_repair_uses_pkexec_and_fixed_environment_wrapper(self) -> None:
        runner = FakePackageRunner(missing={"wine"})
        self.manager(runner, uid=1000).ensure_ready()
        root_commands = [item for item in runner.commands if item[0] == str(PKEXEC)]
        self.assertTrue(root_commands)
        self.assertTrue(all(item[1] == str(ENV) for item in root_commands))
        self.assertTrue(all(item[2] == "DEBIAN_FRONTEND=noninteractive" for item in root_commands))


if __name__ == "__main__":
    unittest.main()
