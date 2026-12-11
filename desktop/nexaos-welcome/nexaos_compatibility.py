#!/usr/bin/env python3
"""Read-only status view for NexaCompat's integrated Windows runtime stack."""
from __future__ import annotations

from dataclasses import dataclass

from PyQt6.QtWidgets import (
    QDialog, QHBoxLayout, QLabel, QMessageBox, QPushButton, QVBoxLayout,
)

from nexaos_runtime_manager import (
    NexaRuntimeManager,
    RuntimeProvisionError,
    UpstreamRuntimeComponents,
)
from nexaos_ntsync import NtsyncHostStatus, inspect_ntsync_host
from nexaos_windows_vm import (
    WindowsVmHostStatus,
    failed_windows_vm_host_status,
    inspect_windows_vm_host,
)


@dataclass(frozen=True)
class CompatibilitySnapshot:
    """Observed runtime package state; this is not an app compatibility verdict."""

    missing_packages: tuple[str, ...]
    wine_available: bool
    dxvk_available: bool
    wine_mono_version: str | None
    vkd3d_proton_version: str | None
    umu_version: str | None
    ntsync: NtsyncHostStatus
    windows_vm: WindowsVmHostStatus

    @property
    def core_ready(self) -> bool:
        return not self.missing_packages


def detect_compatibility(
    runtime_manager: NexaRuntimeManager | None = None,
    ntsync_detector=inspect_ntsync_host,
    vm_detector=inspect_windows_vm_host,
) -> CompatibilitySnapshot:
    """Inspect only NexaCompat-managed runtime components; launch nothing."""
    manager = runtime_manager or NexaRuntimeManager()
    packages = manager.inspect()
    installed = set(packages.installed)
    upstream: UpstreamRuntimeComponents = manager.inspect_upstream_components()
    wine_available = {"wine", "wine32:i386"}.issubset(installed)
    dxvk_available = {
        "dxvk",
        "dxvk-wine32:i386",
        "dxvk-wine64:amd64",
        "libvulkan1",
        "libvulkan1:i386",
    }.issubset(installed)
    try:
        ntsync = ntsync_detector()
    except (OSError, ValueError, RuntimeError) as error:
        ntsync = NtsyncHostStatus(
            "inspection_failed",
            "unknown",
            None,
            False,
            False,
            f"Could not inspect the optional NTSYNC host interface: {error}",
        )
    try:
        windows_vm = vm_detector()
    except (OSError, ValueError, RuntimeError) as error:
        windows_vm = failed_windows_vm_host_status(str(error))
    return CompatibilitySnapshot(
        missing_packages=packages.missing,
        wine_available=wine_available,
        dxvk_available=dxvk_available,
        wine_mono_version=upstream.wine_mono_version,
        vkd3d_proton_version=upstream.vkd3d_proton_version,
        umu_version=upstream.umu_version,
        ntsync=ntsync,
        windows_vm=windows_vm,
    )


class CompatibilityDialog(QDialog):
    """Show the state of the single integrated NexaCompat runtime."""

    def __init__(
        self,
        parent=None,
        runtime_manager: NexaRuntimeManager | None = None,
        ntsync_detector=inspect_ntsync_host,
        vm_detector=inspect_windows_vm_host,
    ) -> None:
        super().__init__(parent)
        self.runtime_manager = runtime_manager or NexaRuntimeManager()
        self.ntsync_detector = ntsync_detector
        self.vm_detector = vm_detector
        self.setWindowTitle("NexaCompat Runtime")
        self.setMinimumWidth(620)
        layout = QVBoxLayout(self)

        heading = QLabel("NexaCompat Runtime")
        heading.setStyleSheet("font-size: 22px; font-weight: 700;")
        layout.addWidget(heading)

        explanation = QLabel(
            "NexaOS manages one Windows compatibility layer. Runtime selection and "
            "dependency setup are handled automatically when you install a Windows program."
        )
        explanation.setWordWrap(True)
        layout.addWidget(explanation)

        self.core_label = QLabel()
        self.wine_label = QLabel()
        self.dxvk_label = QLabel()
        self.mono_label = QLabel()
        self.vkd3d_label = QLabel()
        self.umu_label = QLabel()
        self.ntsync_label = QLabel()
        self.windows_vm_label = QLabel()
        self.detail_label = QLabel()
        self.detail_label.setWordWrap(True)
        for label in (
            self.core_label,
            self.wine_label,
            self.dxvk_label,
            self.mono_label,
            self.vkd3d_label,
            self.umu_label,
            self.ntsync_label,
            self.windows_vm_label,
            self.detail_label,
        ):
            layout.addWidget(label)

        actions = QHBoxLayout()
        self.refresh_button = QPushButton("Refresh status")
        self.refresh_button.clicked.connect(self.refresh)
        close_button = QPushButton("Close")
        close_button.clicked.connect(self.accept)
        actions.addWidget(self.refresh_button)
        actions.addStretch(1)
        actions.addWidget(close_button)
        layout.addLayout(actions)
        self.refresh()

    def refresh(self) -> None:
        self.refresh_button.setEnabled(False)
        try:
            snapshot = detect_compatibility(
                self.runtime_manager, self.ntsync_detector, self.vm_detector
            )
        except RuntimeProvisionError as error:
            self.core_label.setText("Core runtime: Status unavailable")
            for label in (
                self.wine_label,
                self.dxvk_label,
                self.mono_label,
                self.vkd3d_label,
                self.umu_label,
                self.windows_vm_label,
            ):
                label.setText("")
            self.ntsync_label.setText("NTSYNC kernel interface: Status unavailable")
            self.windows_vm_label.setText("Windows VM host preflight: Status unavailable")
            self.detail_label.setText(str(error)[:1200])
            self.refresh_button.setEnabled(True)
            return

        self.core_label.setText(
            "Core runtime: Ready"
            if snapshot.core_ready
            else "Core runtime: Missing required components"
        )
        self.wine_label.setText(
            "Wine x86/x64: Available"
            if snapshot.wine_available
            else "Wine x86/x64: Needs repair"
        )
        self.dxvk_label.setText(
            "DXVK/Vulkan packages: Installed"
            if snapshot.dxvk_available
            else "DXVK/Vulkan packages: Incomplete"
        )
        self.mono_label.setText(
            f"Wine Mono: Verified {snapshot.wine_mono_version}"
            if snapshot.wine_mono_version
            else "Wine Mono: Pinned runtime not staged"
        )
        self.vkd3d_label.setText(
            f"VKD3D-Proton: Verified staged payload {snapshot.vkd3d_proton_version}"
            if snapshot.vkd3d_proton_version
            else "VKD3D-Proton: Verified payload not staged"
        )
        self.umu_label.setText(
            f"UMU: Verified package {snapshot.umu_version}"
            if snapshot.umu_version
            else "UMU: Pinned package not installed"
        )
        self.ntsync_label.setText(
            f"NTSYNC kernel interface: {snapshot.ntsync.status_label}"
        )
        self.windows_vm_label.setText(
            f"Windows VM host preflight: {snapshot.windows_vm.status_label}"
        )

        if snapshot.missing_packages:
            shown = ", ".join(snapshot.missing_packages[:8])
            remainder = len(snapshot.missing_packages) - 8
            if remainder > 0:
                shown += f", and {remainder} more"
            self.detail_label.setText(
                "NexaCompat will request administrator authorization and repair the "
                "fixed core package set automatically before a Windows program is installed. "
                f"Missing now: {shown}"
            )
        else:
            self.detail_label.setText(
                "Core packages are present. Wine Mono is installed into newly created "
                "application prefixes when its pinned MSI is verified. Graphics components "
                "are checked separately for each workload; a staged VKD3D-Proton payload "
                "does not by itself prove Direct3D 12 is enabled in an application prefix."
            )
        self.detail_label.setText(
            f"{self.detail_label.text()}\n{snapshot.ntsync.detail}\n{snapshot.windows_vm.detail}"
        )
        self.refresh_button.setEnabled(True)
