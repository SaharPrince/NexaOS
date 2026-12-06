#!/usr/bin/env python3
"""Discover installed Wine, Steam, and Proton components without launching EXE files."""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from PyQt6.QtWidgets import (
    QDialog, QHBoxLayout, QLabel, QMessageBox, QPushButton, QVBoxLayout,
)

SYSTEM_PATH = "/usr/bin:/usr/games:/bin"


@dataclass(frozen=True)
class RuntimeInfo:
    installed: bool
    executable: str | None = None
    installations: tuple[str, ...] = ()


@dataclass(frozen=True)
class CompatibilitySnapshot:
    wine: RuntimeInfo
    steam: RuntimeInfo
    proton: RuntimeInfo
    lutris: RuntimeInfo


def _find_system_executable(names: tuple[str, ...], system_path: str) -> str | None:
    """Resolve launchers only from fixed OS program directories."""
    for name in names:
        candidate = shutil.which(name, path=system_path)
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def discover_proton_tools(home: Path) -> tuple[str, ...]:
    """Find Steam-managed and custom Proton tools; never execute the discovered files."""
    steam_roots = (
        home / ".steam" / "root",
        home / ".local" / "share" / "Steam",
        home / ".var" / "app" / "com.valvesoftware.Steam" / ".local" / "share" / "Steam",
    )
    discovered: set[str] = set()
    for steam_root in steam_roots:
        groups = (
            (steam_root / "steamapps" / "common").glob("Proton*"),
            (steam_root / "compatibilitytools.d").glob("*"),
        )
        for group in groups:
            for directory in group:
                if not directory.is_dir():
                    continue
                entrypoint = directory / "proton"
                has_manifest = (
                    (directory / "toolmanifest.vdf").is_file()
                    or (directory / "compatibilitytool.vdf").is_file()
                )
                if entrypoint.is_file() and os.access(entrypoint, os.X_OK) and has_manifest:
                    discovered.add(str(directory))
    return tuple(sorted(discovered, key=str.casefold))


def detect_compatibility(
    home: Path | None = None,
    system_path: str = SYSTEM_PATH,
) -> CompatibilitySnapshot:
    """Return installation status without starting Wine, Proton, or a user program."""
    user_home = home if home is not None else Path.home()
    wine = _find_system_executable(("wine", "wine64"), system_path)
    steam = _find_system_executable(("steam",), system_path)
    lutris = _find_system_executable(("lutris",), system_path)
    proton_tools = discover_proton_tools(user_home)
    return CompatibilitySnapshot(
        wine=RuntimeInfo(installed=wine is not None, executable=wine),
        steam=RuntimeInfo(installed=steam is not None, executable=steam),
        proton=RuntimeInfo(installed=bool(proton_tools), installations=proton_tools),
        lutris=RuntimeInfo(installed=lutris is not None, executable=lutris),
    )


class CompatibilityDialog(QDialog):
    """Read-only runtime status view for NexaOS Welcome."""

    def __init__(self, parent=None, home: Path | None = None) -> None:
        super().__init__(parent)
        self.home = home if home is not None else Path.home()
        self.setWindowTitle("Windows Compatibility")
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)
        heading = QLabel("Windows Compatibility")
        heading.setStyleSheet("font-size: 22px; font-weight: 700;")
        layout.addWidget(heading)
        self.wine_label = QLabel()
        self.steam_label = QLabel()
        self.proton_label = QLabel()
        self.lutris_label = QLabel()
        self.detail_label = QLabel()
        self.detail_label.setWordWrap(True)
        for label in (self.wine_label, self.steam_label, self.proton_label, self.lutris_label, self.detail_label):
            layout.addWidget(label)
        actions = QHBoxLayout()
        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(self.refresh)
        self.open_steam_button = QPushButton("Open Steam")
        self.open_steam_button.clicked.connect(self.open_steam)
        self.open_lutris_button = QPushButton("Open Lutris")
        self.open_lutris_button.clicked.connect(self.open_lutris)
        close_button = QPushButton("Close")
        close_button.clicked.connect(self.accept)
        actions.addWidget(self.refresh_button)
        actions.addWidget(self.open_steam_button)
        actions.addWidget(self.open_lutris_button)
        actions.addStretch(1)
        actions.addWidget(close_button)
        layout.addLayout(actions)
        self.refresh()

    def refresh(self) -> None:
        self.snapshot = detect_compatibility(self.home)
        wine, steam, proton, lutris = (
            self.snapshot.wine, self.snapshot.steam, self.snapshot.proton, self.snapshot.lutris
        )
        self.wine_label.setText(
            f"Wine: {'Installed' if wine.installed else 'Not installed'}"
            + (f" — {wine.executable}" if wine.executable else "")
        )
        self.steam_label.setText(
            f"Steam: {'Installed' if steam.installed else 'Not installed'}"
            + (f" — {steam.executable}" if steam.executable else "")
        )
        self.proton_label.setText(
            f"Proton: {len(proton.installations)} installed compatibility tool(s)"
            if proton.installed else "Proton: No local Steam compatibility tool detected"
        )
        self.lutris_label.setText(
            f"Lutris: Installed — {lutris.executable}"
            if lutris.installed else "Lutris: Not installed (used for non-Steam game libraries)"
        )
        if proton.installations:
            names = "\n".join(f"• {Path(item).name}" for item in proton.installations)
            self.detail_label.setText(
                "Detected Proton installations:\n" + names
                + "\n\nSteam-managed Proton versions are installed and updated by Steam."
            )
        elif steam.installed:
            self.detail_label.setText(
                "Open Steam, sign in, then enable Steam Play in Settings. Steam downloads "
                "the selected Proton compatibility tool for your account."
            )
        else:
            self.detail_label.setText(
                "Install the Debian Steam client package to use Proton. Wine is available "
                "independently for Windows desktop applications."
            )
        self.open_steam_button.setEnabled(steam.installed)
        self.open_lutris_button.setEnabled(lutris.installed)

    def open_lutris(self) -> None:
        """Start only the package-managed Lutris game library client."""
        executable = self.snapshot.lutris.executable
        if not executable:
            QMessageBox.information(self, "Lutris unavailable", "Lutris is not installed.")
            return
        try:
            subprocess.Popen(
                [executable], cwd=str(self.home), close_fds=True, start_new_session=True
            )
        except OSError as error:
            QMessageBox.warning(self, "Could not open Lutris", str(error))

    def open_steam(self) -> None:
        """Start only the fixed, package-managed Steam client."""
        executable = self.snapshot.steam.executable
        if not executable:
            QMessageBox.information(self, "Steam unavailable", "Steam is not installed.")
            return
        try:
            subprocess.Popen(
                [executable], cwd=str(self.home), close_fds=True, start_new_session=True
            )
        except OSError as error:
            QMessageBox.warning(self, "Could not open Steam", str(error))
