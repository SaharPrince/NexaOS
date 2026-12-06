from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from nexaos_app_inspector import (
    MAX_REPORT_BYTES,
    MAX_RUNTIME_CONFIG_BYTES,
    NexaAppInspector,
    PeInspectionError,
)


class NexaAppInspectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="nexaos-pe-inspector-")
        self.root = Path(self.temporary.name)
        self.helper = self.root / "nexa-inspect"
        self.helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.helper.chmod(0o700)
        self.executable = self.root / "sample.exe"
        self.executable.write_bytes(b"PE fixture placeholder")
        self.calls: list[tuple[list[str], dict]] = []

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def report(
        *,
        machine: str = "AMD64",
        machine_raw: int = 0x8664,
        imports: list[dict] | None = None,
        delay_imports: list[dict] | None = None,
        clr_runtime: dict | None = None,
        execution: str = "NOT_ATTEMPTED",
    ) -> str:
        return json.dumps({
            "execution": execution,
            "machine": machine,
            "machine_raw": machine_raw,
            "imports": imports or [],
            "delay_imports": delay_imports or [],
            "clr_runtime": clr_runtime,
        })

    def inspector(self, runner):
        return NexaAppInspector(
            self.helper,
            process_runner=runner,
            trusted_helper=lambda _path: True,
        )

    def test_uses_fixed_read_only_inspection_command_and_bounded_environment(self) -> None:
        output = self.report(imports=[{"name": "D3D12.DLL", "symbols": []}])

        def runner(command, **kwargs):
            self.calls.append((list(command), kwargs))
            return SimpleNamespace(returncode=0, stdout=output, stderr="")

        hints = self.inspector(runner).inspect(self.executable)
        self.assertEqual(hints.architecture, "x64")
        self.assertEqual(hints.graphics_requirement, "direct3d12")
        self.assertEqual(hints.imported_libraries, ("D3D12.DLL",))
        command, options = self.calls[0]
        self.assertEqual(command, [
            str(self.helper), "inspect", "--json", str(self.executable)
        ])
        self.assertTrue(options["close_fds"])
        self.assertEqual(options["timeout"], 10.0)
        self.assertEqual(options["env"]["PATH"], "/usr/bin:/usr/sbin:/bin:/sbin")
        self.assertNotIn("LD_PRELOAD", options["env"])

    def test_detects_direct3d9_to11_from_static_imports(self) -> None:
        output = self.report(imports=[
            {"name": "kernel32.dll", "symbols": []},
            {"name": "D3D11.dll", "symbols": []},
            {"name": "dxgi.dll", "symbols": []},
        ])
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)
        self.assertEqual(hints.graphics_requirement, "direct3d9_to11")
        self.assertEqual(hints.detection_basis, "static_pe_imports")

    def test_detects_direct3d12_from_delay_load_imports(self) -> None:
        output = self.report(
            imports=[{"name": "kernel32.dll", "symbols": []}],
            delay_imports=[{"name": "D3D12.dll", "symbols": []}],
        )
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)
        self.assertEqual(hints.graphics_requirement, "direct3d12")
        self.assertEqual(hints.imported_libraries, ("D3D12.dll", "kernel32.dll"))
        self.assertEqual(hints.delay_imported_libraries, ("D3D12.dll",))
        self.assertEqual(hints.detection_basis, "static_and_delay_load_pe_imports")

    def test_delay_import_list_is_validated_independently(self) -> None:
        output = self.report(delay_imports=[{"name": 7, "symbols": []}])
        with self.assertRaisesRegex(PeInspectionError, "delay import library name"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)

    def test_direct3d12_takes_precedence_when_multiple_apis_are_imported(self) -> None:
        output = self.report(imports=[
            {"name": "d3d11.dll", "symbols": []},
            {"name": "d3d12core.dll", "symbols": []},
        ])
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)
        self.assertEqual(hints.graphics_requirement, "direct3d12")

    def test_no_direct3d_static_imports_is_reported_as_no_detected_requirement(self) -> None:
        output = self.report(imports=[
            {"name": "kernel32.dll", "symbols": []},
            {"name": "user32.dll", "symbols": []},
        ])
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)
        self.assertEqual(hints.graphics_requirement, "none")

    @staticmethod
    def clr_runtime_report() -> dict:
        return {
            "header_rva": 0x1000,
            "header_size": 72,
            "major_runtime_version": 2,
            "minor_runtime_version": 5,
            "metadata_rva": 0x1080,
            "metadata_size": 0x50,
            "metadata_version": "v4.0.30319",
            "metadata_stream_count": 1,
            "flags": 0x0000000B,
            "entry_point_token_or_rva": 0x06000001,
            "il_only": True,
            "requires_32bit": True,
            "prefers_32bit": False,
            "strong_name_signed": True,
            "native_entry_point": False,
        }

    def test_detects_clr_managed_executable_without_guessing_framework_target(self) -> None:
        output = self.report(clr_runtime=self.clr_runtime_report())
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)

        self.assertEqual(hints.managed_runtime, "clr")
        self.assertEqual(hints.clr_header_version, "2.5")
        self.assertEqual(hints.clr_metadata_version, "v4.0.30319")
        self.assertEqual(hints.clr_flags, 0x0000000B)

    def test_rejects_inconsistent_clr_runtime_flag_metadata(self) -> None:
        clr = self.clr_runtime_report()
        clr["requires_32bit"] = False
        output = self.report(clr_runtime=clr)
        with self.assertRaisesRegex(PeInspectionError, "inconsistent CLR requires_32bit"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)

    def inspect_with_runtime_config(
        self,
        document: dict,
        *,
        clr_runtime: dict | None = None,
    ):
        runtime_config = self.executable.with_suffix(".runtimeconfig.json")
        runtime_config.write_text(json.dumps(document), encoding="utf-8")
        output = self.report(clr_runtime=clr_runtime)
        return self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)

    def test_reads_framework_dependent_runtimeconfig_for_native_apphost(self) -> None:
        hints = self.inspect_with_runtime_config({
            "runtimeOptions": {
                "tfm": "net8.0-windows",
                "framework": {
                    "name": "Microsoft.NETCore.App",
                    "version": "8.0.5",
                },
                "rollForward": "LatestPatch",
            }
        })

        profile = hints.runtime_requirements
        self.assertEqual(hints.managed_runtime, "dotnet")
        self.assertIsNotNone(profile)
        self.assertEqual(profile.schema_version, 1)
        self.assertEqual(profile.runtime_family, "dotnet")
        self.assertEqual(profile.deployment_model, "framework_dependent")
        self.assertEqual(profile.target_framework, "net8.0-windows")
        self.assertEqual(
            [(item.name, item.version) for item in profile.frameworks],
            [("Microsoft.NETCore.App", "8.0.5")],
        )
        self.assertEqual(profile.roll_forward, "LatestPatch")
        self.assertEqual(profile.evidence, ("runtimeconfig_json",))
        self.assertIsNone(hints.clr_header_version)

    def test_reads_multiple_framework_dependencies_and_combines_clr_evidence(self) -> None:
        hints = self.inspect_with_runtime_config(
            {
                "runtimeOptions": {
                    "tfm": "net8.0",
                    "frameworks": [
                        {"name": "Microsoft.NETCore.App", "version": "8.0.5"},
                        {"name": "Microsoft.AspNetCore.App", "version": "8.0.5"},
                    ],
                }
            },
            clr_runtime=self.clr_runtime_report(),
        )

        profile = hints.runtime_requirements
        self.assertEqual(hints.managed_runtime, "dotnet")
        self.assertIsNotNone(profile)
        self.assertEqual(profile.deployment_model, "framework_dependent")
        self.assertEqual(
            [item.name for item in profile.frameworks],
            ["Microsoft.NETCore.App", "Microsoft.AspNetCore.App"],
        )
        self.assertEqual(
            profile.evidence,
            ("pe_clr_descriptor", "runtimeconfig_json"),
        )
        self.assertEqual(hints.clr_metadata_version, "v4.0.30319")

    def test_reports_self_contained_runtime_declaration_without_claiming_files_exist(self) -> None:
        hints = self.inspect_with_runtime_config({
            "runtimeOptions": {
                "tfm": "net9.0",
                "includedFrameworks": [
                    {"name": "Microsoft.NETCore.App", "version": "9.0.0"},
                ],
            }
        })

        profile = hints.runtime_requirements
        self.assertIsNotNone(profile)
        self.assertEqual(profile.deployment_model, "self_contained_declared")
        self.assertEqual(profile.target_framework, "net9.0")
        self.assertEqual(profile.frameworks[0].version, "9.0.0")
        self.assertEqual(profile.evidence, ("runtimeconfig_json",))

    def test_clr_header_without_runtimeconfig_stays_unknown_not_a_guessed_framework(self) -> None:
        output = self.report(clr_runtime=self.clr_runtime_report())
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)

        profile = hints.runtime_requirements
        self.assertEqual(hints.managed_runtime, "clr")
        self.assertIsNotNone(profile)
        self.assertEqual(profile.runtime_family, "clr")
        self.assertEqual(profile.deployment_model, "unknown")
        self.assertIsNone(profile.target_framework)
        self.assertEqual(profile.frameworks, ())
        self.assertEqual(profile.evidence, ("pe_clr_descriptor",))

    def test_no_clr_header_and_no_runtimeconfig_has_no_managed_runtime_profile(self) -> None:
        output = self.report()
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)
        self.assertIsNone(hints.runtime_requirements)
        self.assertIsNone(hints.managed_runtime)

    def test_rejects_duplicate_runtimeconfig_json_keys(self) -> None:
        runtime_config = self.executable.with_suffix(".runtimeconfig.json")
        runtime_config.write_text(
            '{"runtimeOptions":{"tfm":"net8.0"},"runtimeOptions":{}}',
            encoding="utf-8",
        )
        output = self.report()
        with self.assertRaisesRegex(PeInspectionError, "duplicate keys"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)

    def test_rejects_oversized_runtimeconfig(self) -> None:
        runtime_config = self.executable.with_suffix(".runtimeconfig.json")
        runtime_config.write_bytes(b" " * (MAX_RUNTIME_CONFIG_BYTES + 1))
        output = self.report()
        with self.assertRaisesRegex(PeInspectionError, "1 MiB size limit"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)

    def test_rejects_symlinked_runtimeconfig(self) -> None:
        runtime_config = self.executable.with_suffix(".runtimeconfig.json")
        external = self.root / "external.runtimeconfig.json"
        external.write_text('{"runtimeOptions":{}}', encoding="utf-8")
        runtime_config.symlink_to(external)
        output = self.report()
        with self.assertRaisesRegex(PeInspectionError, "cannot be opened safely"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)

    def test_rejects_invalid_tfm_and_conflicting_framework_declarations(self) -> None:
        invalid_tfm = self.executable.with_suffix(".runtimeconfig.json")
        invalid_tfm.write_text(
            json.dumps({"runtimeOptions": {"tfm": "not-a-tfm"}}),
            encoding="utf-8",
        )
        output = self.report()
        with self.assertRaisesRegex(PeInspectionError, "target framework moniker"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)

        invalid_tfm.write_text(
            json.dumps({
                "runtimeOptions": {
                    "framework": {"name": "Microsoft.NETCore.App", "version": "8.0.0"},
                    "frameworks": [
                        {"name": "Microsoft.AspNetCore.App", "version": "8.0.0"}
                    ],
                }
            }),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(PeInspectionError, "conflicting framework dependency forms"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)

    def test_rejects_malformed_framework_name_or_version(self) -> None:
        runtime_config = self.executable.with_suffix(".runtimeconfig.json")
        runtime_config.write_text(
            json.dumps({
                "runtimeOptions": {
                    "framework": {"name": "Microsoft.NETCore.App", "version": "eight"}
                }
            }),
            encoding="utf-8",
        )
        output = self.report()
        with self.assertRaisesRegex(PeInspectionError, "invalid framework name or version"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)

    def test_accepts_x86_and_rejects_unsupported_machine_types(self) -> None:
        x86 = self.report(machine="x86", machine_raw=0x014C)
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=x86, stderr=""
            )
        ).inspect(self.executable)
        self.assertEqual(hints.architecture, "x86")

        arm64 = self.report(machine="ARM64", machine_raw=0xAA64)
        with self.assertRaisesRegex(PeInspectionError, "architecture"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=arm64, stderr=""
                )
            ).inspect(self.executable)

    def test_rejects_symlinked_and_oversized_executable_inputs(self) -> None:
        linked = self.root / "linked.exe"
        linked.symlink_to(self.executable)
        inspector = self.inspector(
            lambda *_args, **_kwargs: self.fail("inspection must not start")
        )
        with self.assertRaises(PeInspectionError):
            inspector.inspect(linked)
        with self.assertRaisesRegex(PeInspectionError, "absolute file path"):
            inspector.inspect(Path("relative.exe"))

        with self.executable.open("wb") as payload:
            payload.truncate(512 * 1024 * 1024 + 1)
        with self.assertRaises(PeInspectionError):
            inspector.inspect(self.executable)

    def test_rejects_invalid_or_oversized_inspection_reports(self) -> None:
        with self.assertRaisesRegex(PeInspectionError, "invalid JSON"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout="not-json", stderr=""
                )
            ).inspect(self.executable)

        with self.assertRaisesRegex(PeInspectionError, "NOT_ATTEMPTED"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0,
                    stdout=self.report(execution="EXECUTED"),
                    stderr="",
                )
            ).inspect(self.executable)

        with self.assertRaisesRegex(PeInspectionError, "size limit"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=" " * (MAX_REPORT_BYTES + 1), stderr=""
                )
            ).inspect(self.executable)

    def test_nonzero_exit_and_timeout_are_reported(self) -> None:
        with self.assertRaisesRegex(PeInspectionError, "not a supported PE"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=1, stdout="", stderr="invalid PE"
                )
            ).inspect(self.executable)

        def timeout(*_args, **_kwargs):
            raise subprocess.TimeoutExpired("nexa-inspect", 10)

        with self.assertRaisesRegex(PeInspectionError, "timed out"):
            self.inspector(timeout).inspect(self.executable)

    def test_rejects_malformed_import_entries(self) -> None:
        output = json.dumps({
            "execution": "NOT_ATTEMPTED",
            "machine": "AMD64",
            "machine_raw": 0x8664,
            "imports": [{"name": 9}],
        })
        with self.assertRaisesRegex(PeInspectionError, "imported library name"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)


if __name__ == "__main__":
    unittest.main()
