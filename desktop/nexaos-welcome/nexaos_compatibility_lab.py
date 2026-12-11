#!/usr/bin/env python3
"""Run only the NexaOS-owned Windows compatibility fixtures from the desktop."""

from __future__ import annotations

import os
from pathlib import Path

from PyQt6.QtCore import QProcess, QProcessEnvironment, QTimer
from PyQt6.QtGui import QCloseEvent, QTextCursor
from PyQt6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

RUNNER_PATH = "/usr/lib/nexaos/nexaos-compatibility-test-runner"
SYSTEM_PATH = "/usr/bin:/usr/sbin:/bin:/sbin"


class CompatibilityTestLabDialog(QDialog):
    """A fixed, no-file-picker front end for the owned fixture test runner."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.runner_path = RUNNER_PATH
        self.setWindowTitle("NexaOS Compatibility Test Lab")
        self.setMinimumSize(640, 480)
        self.resize(760, 560)

        layout = QVBoxLayout(self)
        heading = QLabel("Compatibility Test Lab")
        heading.setStyleSheet("font-size: 22px; font-weight: 700;")
        layout.addWidget(heading)

        self.scope_label = QLabel(
            "Run NexaOS-owned 32-bit and 64-bit tests for MSI install/repair/uninstall, "
            "Win32 APIs, GUI controls, GDI, Shell/COM, WinSock 2.2 loopback TCP, WinMM "
            "audio-device discovery, OLE Automation, dynamic LoadLibraryW/GetProcAddress "
            "module-load tracing, Direct3D 8 and Direct3D 9/10 rendering, "
            "Direct3D 11 HLSL off-screen shader rendering, and Direct3D 12 "
            "command-queue/resource readback via VKD3D-Proton 3.2. "
            ".NET Framework, DXVK, and D3D12 run when supported "
            "(VKD3D-Proton needs Vulkan 1.3+ and required Vulkan 1.3 features, plus DXVK shared DXGI). "
            "Audio playback is not tested here. "
            "Tests use disposable Wine prefixes "
            "and a private virtual display; no external EXE or MSI files are accepted."
        )
        self.scope_label.setWordWrap(True)
        layout.addWidget(self.scope_label)

        self.status_label = QLabel(
            "Ready. Only NexaOS-owned test fixtures are available."
        )
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        self.output = QPlainTextEdit(self)
        self.output.setReadOnly(True)
        self.output.setPlaceholderText("Test output will appear here.")
        self.output.document().setMaximumBlockCount(2000)
        self.output.setStyleSheet("font-family: monospace; font-size: 11px;")
        layout.addWidget(self.output, 1)

        buttons = QHBoxLayout()
        self.run_button = QPushButton("Run compatibility tests")
        self.run_button.clicked.connect(self.run_tests)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self.cancel_tests)
        self.close_button = QPushButton("Close")
        self.close_button.clicked.connect(self.accept)
        buttons.addWidget(self.run_button)
        buttons.addWidget(self.cancel_button)
        buttons.addStretch(1)
        buttons.addWidget(self.close_button)
        layout.addLayout(buttons)

        self.process = QProcess(self)
        self.process.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self.process.readyReadStandardOutput.connect(self._append_output)
        self.process.finished.connect(self._process_finished)
        self.process.errorOccurred.connect(self._process_error)

    def run_tests(self) -> None:
        if self.process.state() != QProcess.ProcessState.NotRunning:
            return
        runner = Path(self.runner_path)
        if not runner.is_file() or not os.access(runner, os.X_OK):
            self.status_label.setText(
                "The compatibility test runner is not installed in this image."
            )
            return

        environment = QProcessEnvironment.systemEnvironment()
        environment.insert("PATH", SYSTEM_PATH)
        for key in (
            "WINEPREFIX", "WINEARCH", "WINEDEBUG", "WINEDLLOVERRIDES",
            "WINELOADER", "WINESERVER", "WINE", "NEXAOS_COMPAT_FIXTURE_DIR",
            "BASH_ENV", "ENV", "PYTHONPATH", "TMPDIR", "LD_PRELOAD",
            "LD_LIBRARY_PATH", "LD_AUDIT",
        ):
            environment.remove(key)
        self.process.setProcessEnvironment(environment)

        self.output.clear()
        self.status_label.setText(
            "Running owned MSI lifecycle, 32/64-bit API, dynamic DLL-load trace, loopback-network, audio-discovery, COM, D3D8–12, and graphics fixtures…"
        )
        self.run_button.setEnabled(False)
        self.cancel_button.setEnabled(True)
        self.close_button.setEnabled(False)
        self.process.start(self.runner_path, [])

    def cancel_tests(self) -> None:
        if self.process.state() == QProcess.ProcessState.NotRunning:
            return
        self.status_label.setText(
            "Stopping the test runner and cleaning temporary prefixes…"
        )
        self.cancel_button.setEnabled(False)
        self.process.terminate()
        QTimer.singleShot(2500, self._kill_if_running)

    def _kill_if_running(self) -> None:
        if self.process.state() != QProcess.ProcessState.NotRunning:
            self.process.kill()

    def _append_output(self) -> None:
        data = bytes(self.process.readAllStandardOutput()).decode(
            "utf-8", errors="replace"
        )
        if data:
            self.output.moveCursor(QTextCursor.MoveOperation.End)
            self.output.insertPlainText(data)
            self.output.moveCursor(QTextCursor.MoveOperation.End)

    def _process_error(self, error: QProcess.ProcessError) -> None:
        if error == QProcess.ProcessError.FailedToStart:
            self.status_label.setText(
                f"Could not start the compatibility test runner: "
                f"{self.process.errorString()}"
            )
            self._set_idle()

    def _process_finished(
        self, exit_code: int, exit_status: QProcess.ExitStatus
    ) -> None:
        self._append_output()
        if exit_status == QProcess.ExitStatus.NormalExit and exit_code == 0:
            self.status_label.setText(
                "Required API and MSI install/repair/uninstall checks passed. Optional D3D10/D3D11/D3D12, VKD3D-Proton, DXVK, "
                "or .NET checks may be skipped when the driver lacks features; "
                "audio playback still needs hardware testing."
            )
        elif exit_status == QProcess.ExitStatus.CrashExit:
            self.status_label.setText(
                "The test runner stopped unexpectedly. Review the output for details."
            )
        else:
            self.status_label.setText(
                f"Compatibility tests failed or were cancelled (exit code {exit_code}). "
                "Review the output before reporting compatibility."
            )
        self._set_idle()

    def _set_idle(self) -> None:
        self.run_button.setEnabled(True)
        self.cancel_button.setEnabled(False)
        self.close_button.setEnabled(True)

    def reject(self) -> None:
        if self.process.state() != QProcess.ProcessState.NotRunning:
            self.cancel_tests()
            return
        super().reject()

    def closeEvent(self, event: QCloseEvent) -> None:
        if self.process.state() != QProcess.ProcessState.NotRunning:
            self.cancel_tests()
            event.ignore()
            return
        event.accept()


__all__ = ["CompatibilityTestLabDialog", "RUNNER_PATH"]
