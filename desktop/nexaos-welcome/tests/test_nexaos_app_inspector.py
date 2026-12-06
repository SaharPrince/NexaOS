from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from nexaos_app_inspector import (
    MAX_REPORT_BYTES,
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

    def test_detects_clr_managed_executable_without_guessing_framework_target(self) -> None:
        hints = self.inspector(
            lambda *_args, **_kwargs: SimpleNamespace(
                returncode=0,
                stdout=self.report(clr_runtime=        return json.dumps({
            "header_rva": 0x1000,
            "header_size": 72,
            "major_runtime_version": 2,
            "minor_runtime_version": 5,
            "metadata_rva": 0x1080,
            "metadata_size": 0x50,
            "metadata_version": "v4.0.30319",
            "metadata_stream_count": 5,
            "flags": 0x0000000B,
            "entry_point_token_or_rva": 0x06000001,
            "il_only": True,
            "requires_32bit": True,
            "prefers_32bit": False,
            "strong_name_signed": True,
            "native_entry_point": False,
        })),
                stderr="",
            )
        ).inspect(self.executable)

        self.assertEqual(hints.managed_runtime, "clr")
        self.assertEqual(hints.clr_header_version, "2.5")
        self.assertEqual(hints.clr_metadata_version, "v4.0.30319")
        self.assertEqual(hints.clr_flags, 0x0000000B)

    def test_rejects_inconsistent_clr_runtime_flag_metadata(self) -> None:
        clr =         return json.dumps({
            "header_rva": 0x1000,
            "header_size": 72,
            "major_runtime_version": 2,
            "minor_runtime_version": 5,
            "metadata_rva": 0x1080,
            "metadata_size": 0x50,
            "metadata_version": "v4.0.30319",
            "metadata_stream_count": 5,
            "flags": 0x0000000B,
            "entry_point_token_or_rva": 0x06000001,
            "il_only": True,
            "requires_32bit": True,
            "prefers_32bit": False,
            "strong_name_signed": True,
            "native_entry_point": False,
        })
        clr["requires_32bit"] = False
        with self.assertRaisesRegex(PeInspectionError, "inconsistent CLR requires_32bit"):
            self.inspector(
                lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0,
                    stdout=self.report(clr_runtime=clr),
                    stderr="",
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
