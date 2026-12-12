from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from nexaos_app_inspector import (
    MAX_APP_CONFIG_BYTES,
    MAX_DEPS_BYTES,
    MAX_REPORT_BYTES,
    MAX_RUNTIME_CONFIG_BYTES,
    NexaAppInspector,
    PeInspectionError,
    WindowsExecutableHints,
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


    def test_builds_api_family_profile_from_static_and_delay_load_imports(self) -> None:
        output = self.report(
            imports=[
                {"name": "KERNEL32.DLL", "symbols": []},
                {"name": "USER32.dll", "symbols": []},
                {"name": "bcrypt.dll", "symbols": []},
                {"name": "gdiplus.dll", "symbols": []},
                {"name": "msxml6.dll", "symbols": []},
                {"name": "mfplat.dll", "symbols": []},
                {"name": "d3dcompiler_43.dll", "symbols": []},
                {"name": "comctl32.dll", "symbols": []},
                {"name": "comdlg32.dll", "symbols": []},
                {"name": "psapi.dll", "symbols": []},
                {"name": "setupapi.dll", "symbols": []},
                {"name": "wintrust.dll", "symbols": []},
                {"name": "iphlpapi.dll", "symbols": []},
                {"name": "version.dll", "symbols": []},
                {"name": "unknown-vendor.dll", "symbols": []},
            ],
            delay_imports=[
                {"name": "D3D12.dll", "symbols": []},
                {"name": "WINHTTP.dll", "symbols": []},
                {"name": "WebView2Loader.dll", "symbols": []},
                {"name": "mfreadwrite.dll", "symbols": []},
                {"name": "user32.DLL", "symbols": []},
            ],
        )
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)

        profile = {item.family: item.imported_libraries for item in hints.api_family_requirements}
        self.assertEqual(profile["kernel32"], ("kernel32.dll",))
        self.assertEqual(profile["file_system"], ("kernel32.dll",))
        self.assertEqual(profile["user32"], ("user32.dll",))
        self.assertEqual(profile["common_controls"], ("comctl32.dll",))
        self.assertEqual(profile["common_dialogs"], ("comdlg32.dll",))
        self.assertEqual(profile["process_status"], ("psapi.dll",))
        self.assertEqual(profile["device_setup"], ("setupapi.dll",))
        self.assertEqual(profile["trust_verification"], ("wintrust.dll",))
        self.assertEqual(profile["ip_helper"], ("iphlpapi.dll",))
        self.assertEqual(profile["version_info"], ("version.dll",))
        self.assertEqual(profile["cng"], ("bcrypt.dll",))
        self.assertEqual(profile["directx_shader_compiler"], ("d3dcompiler_43.dll",))
        self.assertEqual(profile["direct3d12"], ("d3d12.dll",))
        self.assertEqual(profile["win_http"], ("winhttp.dll",))
        self.assertEqual(profile["gdi_plus"], ("gdiplus.dll",))
        self.assertEqual(profile["xml_services"], ("msxml6.dll",))
        self.assertEqual(profile["media_foundation"], ("mfplat.dll", "mfreadwrite.dll"))
        self.assertEqual(profile["webview2_loader"], ("webview2loader.dll",))
        self.assertNotIn("unknown-vendor", profile)
        self.assertEqual(
            {item.evidence for item in hints.api_family_requirements},
            {"static_or_delay_load_pe_import"},
        )
        # Import discovery is a profile hint only; it must not assert that
        # any API family is implemented or that dynamic imports are absent.
        self.assertEqual(hints.graphics_requirement, "direct3d12")

    def test_detects_gdiplus_and_msxml_native_runtime_families(self) -> None:
        output = self.report(
            imports=[
                {"name": "GDIPlus.dll", "symbols": []},
                {"name": "MSXML3.dll", "symbols": []},
                {"name": "MSXML6.dll", "symbols": []},
            ],
            delay_imports=[
                {"name": "MSXML4.dll", "symbols": []},
            ],
        )
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)

        requirements = {
            item.runtime_id: item.imported_libraries
            for item in hints.native_runtime_requirements
        }
        self.assertEqual(requirements["gdi_plus"], ("gdiplus.dll",))
        self.assertEqual(requirements["msxml3"], ("msxml3.dll",))
        self.assertEqual(requirements["msxml4"], ("msxml4.dll",))
        self.assertEqual(requirements["msxml6"], ("msxml6.dll",))

    def test_detects_legacy_cpp_vb_xml_and_rich_edit_runtime_families(self) -> None:
        output = self.report(
            imports=[
                {"name": "MFC42.DLL", "symbols": []},
                {"name": "MFC71.DLL", "symbols": []},
                {"name": "MFC80U.DLL", "symbols": []},
                {"name": "MFC110U.DLL", "symbols": []},
                {"name": "MFC140U.DLL", "symbols": []},
                {"name": "MSVBVM60.DLL", "symbols": []},
                {"name": "XMlLite.DLL", "symbols": []},
                {"name": "RichEd20.DLL", "symbols": []},
                {"name": "MSFTEDIT.DLL", "symbols": []},
            ],
            delay_imports=[
                {"name": "MSLS31.DLL", "symbols": []},
            ],
        )
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)

        requirements = {
            item.runtime_id: item.imported_libraries
            for item in hints.native_runtime_requirements
        }
        self.assertEqual(requirements["vc_redist_6"], ("mfc42.dll",))
        self.assertEqual(requirements["vc_redist_2003"], ("mfc71.dll",))
        self.assertEqual(requirements["vc_redist_2005"], ("mfc80u.dll",))
        self.assertEqual(requirements["vc_redist_2012"], ("mfc110u.dll",))
        self.assertEqual(requirements["vc_redist_v14"], ("mfc140u.dll",))
        self.assertEqual(requirements["visual_basic_6"], ("msvbvm60.dll",))
        self.assertEqual(requirements["xml_lite"], ("xmllite.dll",))
        self.assertEqual(requirements["rich_edit_20"], ("riched20.dll",))
        self.assertEqual(requirements["rich_edit_41"], ("msftedit.dll",))
        self.assertEqual(requirements["line_services"], ("msls31.dll",))

    def test_detects_dynamic_module_and_api_lookup_imports(self) -> None:
        output = self.report(
            imports=[
                {
                    "name": "KERNEL32.dll",
                    "symbols": ["LoadLibraryW", "GetProcAddress", "GetModuleHandleW"],
                },
                {
                    "name": "NTDLL.dll",
                    "symbols": ["LdrLoadDll", "LdrGetProcedureAddress"],
                },
            ],
            delay_imports=[
                {
                    "name": "API-MS-WIN-CORE-LIBRARYLOADER-L1-2-0.dll",
                    "symbols": ["LoadLibraryExW"],
                },
            ],
        )
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)

        dynamic = hints.dynamic_import_hints
        self.assertEqual(
            set(dynamic.module_loading_apis),
            {"LoadLibraryW", "LdrLoadDll", "LoadLibraryExW"},
        )
        self.assertEqual(
            set(dynamic.procedure_lookup_apis),
            {"GetProcAddress", "LdrGetProcedureAddress"},
        )
        self.assertEqual(set(dynamic.module_lookup_apis), {"GetModuleHandleW"})
        self.assertTrue(dynamic.may_load_modules_dynamically)
        self.assertTrue(dynamic.may_resolve_symbols_dynamically)
        self.assertTrue(dynamic.has_dynamic_dependency_indicators)
        self.assertEqual(
            set(dynamic.evidence),
            {"static_imports", "delay_load_imports"},
        )

    def test_does_not_flag_dynamic_imports_without_known_loader_api_imports(self) -> None:
        output = self.report(imports=[
            {"name": "user32.dll", "symbols": ["MessageBoxW"]},
            {"name": "kernel32.dll", "symbols": ["CreateFileW"]},
        ])
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)

        dynamic = hints.dynamic_import_hints
        self.assertFalse(dynamic.may_load_modules_dynamically)
        self.assertFalse(dynamic.may_resolve_symbols_dynamically)
        self.assertFalse(dynamic.has_dynamic_dependency_indicators)
        self.assertEqual(dynamic.evidence, ())

    def test_rejects_malformed_import_symbol_metadata(self) -> None:
        output = self.report(imports=[
            {"name": "kernel32.dll", "symbols": ["LoadLibraryW", 7]},
        ])
        with self.assertRaisesRegex(PeInspectionError, "invalid import symbol"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)

    def test_classifies_known_api_set_contracts_without_guessing_unknown_contracts(self) -> None:
        output = self.report(imports=[
            {"name": "API-MS-WIN-CORE-FILE-L1-2-0.DLL", "symbols": []},
            {"name": "api-ms-win-core-synch-l1-2-0.dll", "symbols": []},
            {"name": "ext-ms-win-ntuser-window-l1-1-0.dll", "symbols": []},
            {"name": "ext-ms-win-gdi-dc-create-l1-1-0.dll", "symbols": []},
            {"name": "api-ms-win-crt-heap-l1-1-0.dll", "symbols": []},
            {"name": "api-ms-win-vendor-private-l1-1-0.dll", "symbols": []},
        ])
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)
        profile = {item.family: item.imported_libraries for item in hints.api_family_requirements}
        self.assertEqual(profile["file_system"], ("api-ms-win-core-file-l1-2-0.dll",))
        self.assertEqual(profile["kernel32"], ("api-ms-win-core-synch-l1-2-0.dll",))
        self.assertEqual(profile["user32"], ("ext-ms-win-ntuser-window-l1-1-0.dll",))
        self.assertEqual(profile["gdi32"], ("ext-ms-win-gdi-dc-create-l1-1-0.dll",))
        self.assertEqual(profile["crt"], ("api-ms-win-crt-heap-l1-1-0.dll",))
        self.assertNotIn("api-ms-win-vendor-private-l1-1-0.dll", {
            library for item in hints.api_family_requirements for library in item.imported_libraries
        })

    def test_detects_known_visual_cpp_runtime_families_from_static_and_delay_imports(self) -> None:
        output = self.report(
            imports=[
                {"name": "MSVCP140.dll", "symbols": []},
                {"name": "MSVCR120.dll", "symbols": []},
                {"name": "msvcrt.dll", "symbols": []},
            ],
            delay_imports=[
                {"name": "VCRUNTIME140_1.dll", "symbols": []},
            ],
        )
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)

        self.assertEqual(
            {
                item.runtime_id: item.imported_libraries
                for item in hints.native_runtime_requirements
            },
            {
                "vc_redist_2013": ("msvcr120.dll",),
                "vc_redist_v14": ("msvcp140.dll", "vcruntime140_1.dll"),
            },
        )
        # Imports are evidence of a runtime family, not proof that the runtime
        # is absent: app-local DLLs may already satisfy the dependency.
        self.assertEqual(
            {item.evidence for item in hints.native_runtime_requirements},
            {"static_or_delay_load_pe_import"},
        )

    def test_detects_legacy_directx_helper_and_input_audio_dependencies(self) -> None:
        output = self.report(
            imports=[
                {"name": "D3DX9_43.DLL", "symbols": []},
                {"name": "D3DCompiler_43.dll", "symbols": []},
                {"name": "dinput8.dll", "symbols": []},
                {"name": "xinput1_3.dll", "symbols": []},
                {"name": "xactengine3_2.dll", "symbols": []},
                {"name": "xaudio2_9.dll", "symbols": []},
            ],
            delay_imports=[
                {"name": "D3DX10_43.dll", "symbols": []},
                {"name": "D3DX11_43.dll", "symbols": []},
            ],
        )
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)

        self.assertEqual(
            {
                item.runtime_id: item.imported_libraries
                for item in hints.native_runtime_requirements
            },
            {
                "directx_d3dx9": ("d3dx9_43.dll",),
                "directx_d3dx10": ("d3dx10_43.dll",),
                "directx_d3dx11": ("d3dx11_43.dll",),
                "directx_d3dcompiler_43": ("d3dcompiler_43.dll",),
                "directx_dinput8": ("dinput8.dll",),
                "directx_xinput": ("xinput1_3.dll",),
                "directx_xact": ("xactengine3_2.dll",),
                "directx_xaudio29": ("xaudio2_9.dll",),
            },
        )
        families = {item.family for item in hints.api_family_requirements}
        self.assertTrue({
            "directx9_helper", "directx10_helper", "directx11_helper",
            "directx_shader_compiler", "direct_input", "xinput", "xact", "audio",
        }.issubset(families))


    def test_assesses_native_runtime_dlls_in_app_directory_and_selected_prefix(self) -> None:
        output = self.report(imports=[
            {"name": "MSVCP140.dll", "symbols": []},
            {"name": "VCRUNTIME140_1.dll", "symbols": []},
        ])
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)
        prefix = self.root / "prefix"
        system32 = prefix / "drive_c" / "windows" / "system32"
        system32.mkdir(parents=True)
        (self.executable.parent / "MSVCP140.DLL").write_bytes(b"app-local")
        (system32 / "VCRUNTIME140_1.DLL").write_bytes(b"prefix-runtime")

        assessment = self.inspector(
            lambda *_args, **_kwargs: self.fail("native assessment must be read-only")
        ).assess_native_runtime_requirements(
            self.executable, prefix, hints, "win64"
        )
        self.assertEqual(assessment.status, "imports_present")
        self.assertEqual(
            assessment.runtimes[0].available_libraries,
            ("msvcp140.dll", "vcruntime140_1.dll"),
        )
        self.assertEqual(assessment.runtimes[0].missing_libraries, ())

    def test_assesses_x86_runtime_imports_in_syswow64_of_win64_prefix(self) -> None:
        output = self.report(
            machine="x86", machine_raw=0x014C,
            imports=[{"name": "MSVCR120.dll", "symbols": []}],
        )
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)
        prefix = self.root / "prefix"
        syswow64 = prefix / "drive_c" / "windows" / "syswow64"
        system32 = prefix / "drive_c" / "windows" / "system32"
        syswow64.mkdir(parents=True)
        system32.mkdir(parents=True)
        (syswow64 / "msvcr120.dll").write_bytes(b"x86-runtime")

        assessment = self.inspector(
            lambda *_args, **_kwargs: self.fail("native assessment must be read-only")
        ).assess_native_runtime_requirements(
            self.executable, prefix, hints, "win64"
        )
        self.assertEqual(assessment.status, "imports_present")
        self.assertIn("syswow64", assessment.searched_locations[1])
        self.assertEqual(assessment.runtimes[0].available_libraries, ("msvcr120.dll",))

    def test_reports_missing_native_imports_without_installing_anything(self) -> None:
        output = self.report(imports=[
            {"name": "MSVCP140.dll", "symbols": []},
        ])
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)
        prefix = self.root / "prefix"
        (prefix / "drive_c" / "windows" / "system32").mkdir(parents=True)

        assessment = self.inspector(
            lambda *_args, **_kwargs: self.fail("native assessment must not execute a process")
        ).assess_native_runtime_requirements(
            self.executable, prefix, hints, "win64"
        )
        self.assertEqual(assessment.status, "missing_imports")
        self.assertEqual(assessment.runtimes[0].missing_libraries, ("msvcp140.dll",))
        self.assertIn("not found", assessment.summary)

    def test_rejects_unsafe_prefix_and_wrong_architecture_for_native_assessment(self) -> None:
        output = self.report(imports=[
            {"name": "MSVCP140.dll", "symbols": []},
        ])
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)
        prefix = self.root / "prefix"
        (prefix / "drive_c" / "windows" / "system32").mkdir(parents=True)
        inspector = self.inspector(
            lambda *_args, **_kwargs: self.fail("native assessment must be read-only")
        )
        self.assertEqual(
            inspector.assess_native_runtime_requirements(
                self.executable, prefix, hints, "win32"
            ).status,
            "prefix_unavailable",
        )
        linked_prefix = self.root / "linked-prefix"
        linked_prefix.symlink_to(prefix, target_is_directory=True)
        self.assertEqual(
            inspector.assess_native_runtime_requirements(
                self.executable, linked_prefix, hints, "win64"
            ).status,
            "prefix_unavailable",
        )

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

    def test_detects_direct3d8_from_static_and_delay_load_imports(self) -> None:
        output = self.report(
            imports=[{"name": "kernel32.dll", "symbols": []}],
            delay_imports=[{"name": "D3D8.dll", "symbols": []}],
        )
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)
        self.assertEqual(hints.graphics_requirement, "direct3d8_to11")
        self.assertIn("d3d8.dll", {
            library.casefold() for library in hints.delay_imported_libraries
        })
        profile = {item.family for item in hints.api_family_requirements}
        self.assertIn("direct3d8", profile)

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

    def test_assesses_exact_framework_versions_in_selected_win64_prefix(self) -> None:
        hints = self.inspect_with_runtime_config({
            "runtimeOptions": {
                "tfm": "net8.0",
                "frameworks": [
                    {"name": "Microsoft.NETCore.App", "version": "8.0.5"},
                    {"name": "Microsoft.AspNetCore.App", "version": "8.0.5"},
                ],
            }
        })
        prefix = self.root / "prefix"
        core = (
            prefix / "drive_c" / "Program Files" / "dotnet" / "shared"
            / "Microsoft.NETCore.App" / "8.0.5"
        )
        aspnet = (
            prefix / "drive_c" / "Program Files" / "dotnet" / "shared"
            / "Microsoft.AspNetCore.App" / "8.0.5"
        )
        core.mkdir(parents=True)
        aspnet.mkdir(parents=True)
        (core / "System.Private.CoreLib.dll").write_bytes(b"fixture")
        (aspnet / "Microsoft.AspNetCore.dll").write_bytes(b"fixture")

        inspector = self.inspector(
            lambda *_args, **_kwargs: self.fail("assessment must not execute a process")
        )
        assessment = inspector.assess_runtime_requirements(
            self.executable, prefix, hints, "win64"
        )
        self.assertEqual(assessment.status, "frameworks_exactly_present")
        self.assertEqual(
            [(item.name, item.exact_version_available) for item in assessment.frameworks],
            [("Microsoft.NETCore.App", True), ("Microsoft.AspNetCore.App", True)],
        )
        self.assertIn("exact-version", assessment.summary.lower())

    def test_reports_alternate_framework_versions_without_assuming_roll_forward(self) -> None:
        hints = self.inspect_with_runtime_config({
            "runtimeOptions": {
                "tfm": "net8.0",
                "framework": {
                    "name": "Microsoft.NETCore.App",
                    "version": "8.0.5",
                },
                "rollForward": "LatestPatch",
            }
        })
        prefix = self.root / "prefix"
        runtime = (
            prefix / "drive_c" / "Program Files" / "dotnet" / "shared"
            / "Microsoft.NETCore.App" / "8.0.9"
        )
        runtime.mkdir(parents=True)
        (runtime / "System.Private.CoreLib.dll").write_bytes(b"fixture")

        assessment = self.inspector(
            lambda *_args, **_kwargs: self.fail("assessment must be read-only")
        ).assess_runtime_requirements(self.executable, prefix, hints, "win64")
        self.assertEqual(assessment.status, "other_framework_versions_present")
        self.assertEqual(assessment.frameworks[0].available_versions, ("8.0.9",))
        self.assertFalse(assessment.frameworks[0].exact_version_available)

    def test_uses_program_files_x86_for_32_bit_app_in_win64_prefix(self) -> None:
        hints = self.inspect_with_runtime_config({
            "runtimeOptions": {
                "framework": {
                    "name": "Microsoft.NETCore.App",
                    "version": "8.0.5",
                }
            }
        })
        hints = WindowsExecutableHints(
            architecture="x86",
            graphics_requirement=hints.graphics_requirement,
            imported_libraries=hints.imported_libraries,
            managed_runtime=hints.managed_runtime,
            clr_header_version=hints.clr_header_version,
            clr_metadata_version=hints.clr_metadata_version,
            clr_flags=hints.clr_flags,
            runtime_requirements=hints.runtime_requirements,
        )
        prefix = self.root / "prefix"
        runtime = (
            prefix / "drive_c" / "Program Files (x86)" / "dotnet" / "shared"
            / "Microsoft.NETCore.App" / "8.0.5"
        )
        runtime.mkdir(parents=True)
        (runtime / "System.Private.CoreLib.dll").write_bytes(b"fixture")

        assessment = self.inspector(
            lambda *_args, **_kwargs: self.fail("assessment must be read-only")
        ).assess_runtime_requirements(self.executable, prefix, hints, "win64")
        self.assertEqual(assessment.status, "frameworks_exactly_present")
        self.assertIn("Program Files (x86)", assessment.searched_locations[0])

    def test_ignores_symlinked_runtime_directories(self) -> None:
        hints = self.inspect_with_runtime_config({
            "runtimeOptions": {
                "framework": {
                    "name": "Microsoft.NETCore.App",
                    "version": "8.0.5",
                }
            }
        })
        prefix = self.root / "prefix"
        shared = prefix / "drive_c" / "Program Files" / "dotnet" / "shared"
        framework_root = shared / "Microsoft.NETCore.App"
        framework_root.mkdir(parents=True)
        external = self.root / "external-runtime"
        external.mkdir()
        (external / "System.Private.CoreLib.dll").write_bytes(b"fixture")
        (framework_root / "8.0.5").symlink_to(external, target_is_directory=True)

        assessment = self.inspector(
            lambda *_args, **_kwargs: self.fail("assessment must be read-only")
        ).assess_runtime_requirements(self.executable, prefix, hints, "win64")
        self.assertEqual(assessment.status, "frameworks_not_found")

    def test_self_contained_runtime_assessment_requires_local_host_payload(self) -> None:
        hints = self.inspect_with_runtime_config({
            "runtimeOptions": {
                "tfm": "net9.0",
                "includedFrameworks": [
                    {"name": "Microsoft.NETCore.App", "version": "9.0.0"},
                ],
            }
        })
        inspector = self.inspector(
            lambda *_args, **_kwargs: self.fail("assessment must be read-only")
        )
        incomplete = inspector.assess_runtime_requirements(
            self.executable, self.root / "prefix", hints, "win64"
        )
        self.assertEqual(incomplete.status, "self_contained_payload_unverified")

        for name in ("hostfxr.dll", "hostpolicy.dll", "coreclr.dll"):
            (self.root / name).write_bytes(b"fixture")
        complete = inspector.assess_runtime_requirements(
            self.executable, self.root / "prefix", hints, "win64"
        )
        self.assertEqual(complete.status, "self_contained_runtime_files_present")

    def test_rejects_unknown_roll_forward_policy(self) -> None:
        runtime_config = self.executable.with_suffix(".runtimeconfig.json")
        runtime_config.write_text(
            json.dumps({
                "runtimeOptions": {
                    "framework": {"name": "Microsoft.NETCore.App", "version": "8.0.0"},
                    "rollForward": "EnableAnything",
                }
            }),
            encoding="utf-8",
        )
        output = self.report()
        with self.assertRaisesRegex(PeInspectionError, "invalid rollForward"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)

    def inspect_with_app_config(
        self,
        xml: str,
        *,
        clr_runtime: dict | None = None,
    ):
        config = Path(f"{self.executable}.config")
        config.write_text(xml, encoding="utf-8")
        output = self.report(clr_runtime=clr_runtime)
        return self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)

    def inspect_with_deps_manifest(self, document: dict):
        manifest = self.executable.with_suffix(".deps.json")
        manifest.write_text(json.dumps(document), encoding="utf-8")
        output = self.report()
        return self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0, stdout=output, stderr=""
            )
        ).inspect(self.executable)

    @staticmethod
    def deps_manifest_document() -> dict:
        target_name = ".NETCoreApp,Version=v8.0/win-x64"
        return {
            "runtimeTarget": {"name": target_name, "signature": ""},
            "targets": {
                target_name: {
                    "SampleApp/1.0.0": {
                        "runtime": {"lib/net8.0/SampleApp.dll": {}},
                        "native": {"runtimes/win-x64/native/codec.dll": {}},
                        "runtimeTargets": {
                            "runtimes/win-x64/lib/net8.0/Satellite.dll": {
                                "rid": "win-x64",
                                "assetType": "runtime",
                            },
                            "runtimes/win-x64/native/helper.dll": {
                                "rid": "win-x64",
                                "assetType": "native",
                            },
                        },
                    },
                },
            },
            "libraries": {
                "SampleApp/1.0.0": {
                    "type": "project",
                    "serviceable": False,
                    "sha512": "",
                },
            },
        }

    def test_detects_legacy_net_framework_target_from_app_config(self) -> None:
        hints = self.inspect_with_app_config(
            """<?xml version="1.0" encoding="utf-8"?>
            <configuration>
              <startup useLegacyV2RuntimeActivationPolicy="true">
                <supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.8.1" />
              </startup>
            </configuration>""",
            clr_runtime=self.clr_runtime_report(),
        )

        profile = hints.runtime_requirements
        self.assertEqual(hints.managed_runtime, "dotnet_framework")
        self.assertIsNotNone(profile)
        self.assertEqual(profile.runtime_family, "dotnet_framework")
        self.assertEqual(profile.target_framework, ".NETFramework,Version=v4.8.1")
        self.assertEqual(
            [(item.name, item.version) for item in profile.frameworks],
            [("Microsoft.NETFramework", "4.8.1")],
        )
        self.assertEqual(profile.selection_policy, "first_available")
        self.assertTrue(profile.legacy_v2_runtime_activation_policy)
        self.assertIn("app_config_supported_runtime", profile.evidence)
        self.assertIn("pe_clr_descriptor", profile.evidence)

    def test_preserves_ordered_legacy_supported_runtime_fallback_choices(self) -> None:
        hints = self.inspect_with_app_config(
            """<configuration>
              <startup>
                <supportedRuntime version="v2.0.50727" />
                <supportedRuntime version="v1.1.4322" />
              </startup>
            </configuration>"""
        )

        profile = hints.runtime_requirements
        self.assertIsNotNone(profile)
        self.assertEqual(profile.runtime_family, "dotnet_framework")
        self.assertIsNone(profile.target_framework)
        self.assertEqual(profile.selection_policy, "first_available")
        self.assertEqual(
            [(item.name, item.version) for item in profile.frameworks],
            [("CLR", "2.0.50727"), ("CLR", "1.1.4322")],
        )

    def test_detects_legacy_required_runtime_for_framework_10(self) -> None:
        hints = self.inspect_with_app_config(
            """<configuration>
              <startup>
                <requiredRuntime version="v1.0.3705" />
              </startup>
            </configuration>"""
        )
        profile = hints.runtime_requirements
        self.assertIsNotNone(profile)
        self.assertEqual(profile.runtime_family, "dotnet_framework")
        self.assertEqual(profile.frameworks[0].name, "CLR")
        self.assertEqual(profile.frameworks[0].version, "1.0.3705")

    def test_rejects_unsafe_or_malformed_legacy_app_config(self) -> None:
        with self.assertRaisesRegex(PeInspectionError, "DTD.*entities"):
            self.inspect_with_app_config(
                """<!DOCTYPE configuration [<!ENTITY marker "blocked">]>
                <configuration><startup>
                  <supportedRuntime version="v4.0" />
                </startup></configuration>"""
            )

        with self.assertRaisesRegex(PeInspectionError, "invalid .NET Framework SKU"):
            self.inspect_with_app_config(
                """<configuration><startup>
                  <supportedRuntime version="v4.0" sku=".NETFramework,Version=bad" />
                </startup></configuration>"""
            )

        with self.assertRaisesRegex(PeInspectionError, "mixes supportedRuntime"):
            self.inspect_with_app_config(
                """<configuration><startup>
                  <supportedRuntime version="v4.0" />
                  <requiredRuntime version="v1.0.3705" />
                </startup></configuration>"""
            )

    def test_rejects_oversized_and_symlinked_legacy_app_config(self) -> None:
        config = Path(f"{self.executable}.config")
        config.write_bytes(b" " * (MAX_APP_CONFIG_BYTES + 1))
        output = self.report()
        with self.assertRaisesRegex(PeInspectionError, "size limit"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)

        config.unlink()
        external = self.root / "external.config"
        external.write_text(
            '<configuration><startup><supportedRuntime version="v4.0"/></startup></configuration>',
            encoding="utf-8",
        )
        config.symlink_to(external)
        with self.assertRaisesRegex(PeInspectionError, "cannot be opened safely"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)

    def test_assesses_architecture_specific_wine_mono_runtime_in_prefix(self) -> None:
        hints = self.inspect_with_app_config(
            """<configuration><startup>
              <supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.8" />
            </startup></configuration>"""
        )
        prefix = self.root / "wine-prefix"
        mono_bin = (
            prefix / "drive_c" / "windows" / "mono" / "mono-2.0" / "bin"
        )
        mono_bin.mkdir(parents=True)
        (mono_bin / "libmono-2.0-x86_64.dll").write_bytes(b"verified fixture")

        inspector = self.inspector(
            lambda *_args, **_kwargs: self.fail("runtime assessment must not execute a process")
        )
        assessment = inspector.assess_runtime_requirements(
            self.executable, prefix, hints, "win64"
        )
        self.assertEqual(assessment.status, "wine_mono_prefix_runtime_present")
        self.assertEqual(assessment.runtime_family, "dotnet_framework")
        self.assertEqual(assessment.target_framework, ".NETFramework,Version=v4.8")
        self.assertIn("Wine Mono runtime files", assessment.summary)

    def test_uses_x86_wine_mono_payload_for_x86_app_in_win64_prefix(self) -> None:
        hints = self.inspect_with_app_config(
            """<configuration><startup>
              <supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.7.2" />
            </startup></configuration>"""
        )
        hints = WindowsExecutableHints(
            architecture="x86",
            graphics_requirement=hints.graphics_requirement,
            imported_libraries=hints.imported_libraries,
            managed_runtime=hints.managed_runtime,
            runtime_requirements=hints.runtime_requirements,
        )
        prefix = self.root / "wine-prefix"
        mono_bin = (
            prefix / "drive_c" / "windows" / "mono" / "mono-2.0" / "bin"
        )
        mono_bin.mkdir(parents=True)
        (mono_bin / "libmono-2.0-x86.dll").write_bytes(b"verified fixture")

        assessment = self.inspector(
            lambda *_args, **_kwargs: self.fail("runtime assessment must be read-only")
        ).assess_runtime_requirements(self.executable, prefix, hints, "win64")
        self.assertEqual(assessment.status, "wine_mono_prefix_runtime_present")

    def test_does_not_count_symlinked_or_missing_wine_mono_runtime_files(self) -> None:
        hints = self.inspect_with_app_config(
            """<configuration><startup>
              <supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.8" />
            </startup></configuration>"""
        )
        prefix = self.root / "wine-prefix"
        mono_bin = (
            prefix / "drive_c" / "windows" / "mono" / "mono-2.0" / "bin"
        )
        mono_bin.mkdir(parents=True)
        external = self.root / "external-mono.dll"
        external.write_bytes(b"external")
        (mono_bin / "libmono-2.0-x86_64.dll").symlink_to(external)
        inspector = self.inspector(
            lambda *_args, **_kwargs: self.fail("runtime assessment must be read-only")
        )
        assessment = inspector.assess_runtime_requirements(
            self.executable, prefix, hints, "win64"
        )
        self.assertEqual(assessment.status, "wine_mono_prefix_runtime_missing")

    def test_parses_selected_deps_json_target_and_asset_categories(self) -> None:
        hints = self.inspect_with_deps_manifest(self.deps_manifest_document())

        manifest = hints.dependency_manifest
        self.assertIsNotNone(manifest)
        self.assertEqual(manifest.schema_version, 1)
        self.assertEqual(manifest.target_framework, ".NETCoreApp,Version=v8.0")
        self.assertEqual(manifest.runtime_identifier, "win-x64")
        self.assertEqual(manifest.library_count, 1)
        self.assertEqual(manifest.managed_asset_count, 2)
        self.assertEqual(manifest.native_asset_count, 2)
        self.assertIn("lib/net8.0/SampleApp.dll", manifest.managed_assets)
        self.assertIn("runtimes/win-x64/native/codec.dll", manifest.native_assets)
        self.assertEqual(hints.runtime_requirements.runtime_family, "dotnet")
        self.assertEqual(hints.runtime_requirements.deployment_model, "unknown")

        assessment = self.inspector(
            lambda *_args, **_kwargs: self.fail("assessment must be read-only")
        ).assess_runtime_requirements(
            self.executable,
            self.root / "not-created-prefix",
            hints,
            "win64",
        )
        self.assertEqual(assessment.status, "dotnet_runtime_target_unresolved")
        self.assertIn(".NETCoreApp,Version=v8.0", assessment.summary)
        self.assertIn("2 managed runtime assets", assessment.summary)
        self.assertIn("2 native assets", assessment.summary)

    def test_rejects_invalid_or_unsafe_deps_json_targets_and_assets(self) -> None:
        invalid = self.deps_manifest_document()
        invalid["runtimeTarget"]["name"] = ".NETCoreApp,Version=v8.0/../../host"
        with self.assertRaisesRegex(PeInspectionError, "valid selected target"):
            self.inspect_with_deps_manifest(invalid)

        invalid = self.deps_manifest_document()
        target = next(iter(invalid["targets"].values()))
        target["SampleApp/1.0.0"]["runtime"] = {"../outside.dll": {}}
        with self.assertRaisesRegex(PeInspectionError, "unsafe asset path"):
            self.inspect_with_deps_manifest(invalid)

    def test_rejects_duplicate_and_oversized_deps_json_manifests(self) -> None:
        manifest = self.executable.with_suffix(".deps.json")
        manifest.write_text(
            '{"runtimeTarget":{"name":"a"},"runtimeTarget":{"name":"b"}}',
            encoding="utf-8",
        )
        output = self.report()
        with self.assertRaisesRegex(PeInspectionError, "duplicate keys"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=output, stderr=""
                )
            ).inspect(self.executable)

        manifest.write_bytes(b" " * (MAX_DEPS_BYTES + 1))
        with self.assertRaisesRegex(PeInspectionError, "size limit"):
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
