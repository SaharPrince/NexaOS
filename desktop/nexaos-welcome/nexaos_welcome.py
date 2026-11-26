#!/usr/bin/env python3
"""NexaOS Welcome: a lightweight LXQt-facing desktop hub.

This application provides a home-confined file browser and opens installed
desktop settings through fixed executable paths. It never constructs shell
commands and never executes Windows files. The .exe chooser is preview-only.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from PyQt6.QtCore import Qt
from nexaos_task_manager import NexaTaskManager
from nexaos_installation import collect_installation_preflight
from nexaos_preferences import ACCENT_COLORS, PreferencesDialog, apply_lxqt_preferences, load_preferences, save_preferences
from nexaos_file_browser import (
    FileBrowserDialog,
    SafeDirectoryReader,
    build_controller_preview_request,
    filter_entries,
    request_controller_preview,
    sort_entries,
)

from PyQt6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFrame,
    QGridLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)


def safe_display_name(value: str) -> str:
    """Remove control characters before showing untrusted filenames."""
    return "".join(char if char.isprintable() else "\uFFFD" for char in value)[:180]


class NexaWelcome(QMainWindow):
    PROGRAMS = {
        "lxqt-config-appearance": "/usr/bin/lxqt-config-appearance",
        "lxqt-config-monitor": "/usr/bin/lxqt-config-monitor",
        "lxqt-config-input": "/usr/bin/lxqt-config-input",
        "lxqt-config": "/usr/bin/lxqt-config",
    }

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("NexaOS Welcome")
        self.setMinimumSize(760, 520)
        self.resize(900, 620)

        root = QWidget(self)
        root.setObjectName("root")
        outer = QVBoxLayout(root)
        outer.setContentsMargins(32, 28, 32, 28)
        outer.setSpacing(18)

        brand = QLabel("NexaOS")
        brand.setObjectName("brand")
        subtitle = QLabel("A familiar desktop. Your way.")
        subtitle.setObjectName("subtitle")
        outer.addWidget(brand)
        outer.addWidget(subtitle)

        status = QLabel(
            "Your desktop is ready. Personalize your workspace or open your files."
        )
        status.setWordWrap(True)
        status.setObjectName("status")
        outer.addWidget(status)

        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(14)
        outer.addLayout(grid)

        self.file_button = self._tile(
            "Open Files", "Browse documents, downloads, and folders.",
            self._open_file_browser,
        )
        self.appearance_button = self._tile(
            "Appearance", "Choose themes, icons, and desktop appearance.",
            lambda: self._open_program("lxqt-config-appearance"),
        )
        self.display_button = self._tile(
            "Display", "Adjust your screen and monitor settings.",
            lambda: self._open_program("lxqt-config-monitor"),
        )
        self.input_button = self._tile(
            "Keyboard & Mouse", "Configure keyboard and pointing devices.",
            lambda: self._open_program("lxqt-config-input"),
        )
        self.settings_button = self._tile(
            "System Settings", "Open the LXQt settings center.",
            lambda: self._open_program("lxqt-config"),
        )
        self.preview_button = self._tile(
            "Windows App Preview", "Inspect a selected .exe filename without running it.",
            self._choose_executable,
        )
        self.task_manager_button = self._tile(
            "Task Manager", "View processes and system usage without changing processes.",
            self._open_task_manager,
        )
        self.installation_button = self._tile(
            "Installation", "Review the installation environment and installer status.",
            self._show_installation_status,
        )
        self.preferences_button = self._tile(
            "NexaOS Preferences", "Customize Welcome, panel position, and file-manager behaviour.",
            self._open_preferences,
        )

        for index, tile in enumerate((
            self.file_button, self.appearance_button, self.display_button,
            self.input_button, self.settings_button, self.preview_button,
            self.task_manager_button, self.installation_button,
            self.preferences_button,
        )):
            grid.addWidget(tile, index // 3, index % 3)

        footer = QLabel(
            "NexaOS preview • Windows application execution is not enabled"
        )
        footer.setObjectName("footer")
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        outer.addStretch(1)
        outer.addWidget(footer)
        self.setCentralWidget(root)
        self.preferences = load_preferences()
        self._apply_preferences()

    def _tile(self, title: str, description: str, callback) -> QFrame:
        tile = QFrame()
        tile.setProperty("tile", True)
        layout = QVBoxLayout(tile)
        layout.setContentsMargins(0, 8, 0, 0)
        button = QPushButton(title)
        button.setMinimumHeight(48)
        button.clicked.connect(callback)
        detail = QLabel(description)
        detail.setProperty("class", "tile-description")
        detail.setWordWrap(True)
        detail.setContentsMargins(16, 0, 16, 12)
        layout.addWidget(button)
        layout.addWidget(detail)
        tile.setMinimumHeight(118)
        return tile

    def _open_program(self, program: str) -> None:
        executable = self.PROGRAMS.get(program)
        if executable is None or not os.path.isfile(executable) or not os.access(executable, os.X_OK):
            QMessageBox.warning(
                self, "Not available",
                f"{program} is not installed in this desktop image.",
            )
            return
        try:
            subprocess.Popen([executable], close_fds=True)
        except OSError as error:
            QMessageBox.critical(
                self, "Could not open application",
                f"The desktop application could not be started: {error}",
            )

    def _open_file_browser(self) -> None:
        browser = FileBrowserDialog(self, show_hidden=self.preferences['file_manager_show_hidden'], sort_descending=self.preferences['file_manager_sort_order'] == 'descending')
        browser.exec()

    def _open_task_manager(self) -> None:
        manager = NexaTaskManager(self)
        manager.exec()

    def _apply_preferences(self) -> None:
        selected_theme = self.preferences['theme']
        light = selected_theme == 'Light' or (selected_theme == 'System' and self.palette().color(self.backgroundRole()).lightness() >= 128)
        background = '#f3f6fa' if light else '#101722'
        foreground = '#17212d' if light else '#edf3fb'
        muted = '#536579' if light else '#9fb4cc'
        tile = '#ffffff' if light else '#1a2737'
        hover = '#e8f0fa' if light else '#22354a'
        accent = ACCENT_COLORS[self.preferences['accent']]
        scale = self.preferences['text_scale'] / 100
        self.setStyleSheet(f'''
            QWidget#root {{ background: {background}; color: {foreground}; }}
            QLabel#brand {{ color: {foreground}; font-size: {round(34 * scale)}px; font-weight: 700; }}
            QLabel#subtitle {{ color: {muted}; font-size: {round(17 * scale)}px; }}
            QLabel#status {{ color: {foreground}; font-size: {round(14 * scale)}px; padding: 10px 0; }}
            QLabel#footer {{ color: {muted}; font-size: {round(11 * scale)}px; padding-top: 10px; }}
            QFrame {{ background: {tile}; border: 1px solid {accent}; border-radius: 12px; }}
            QFrame:hover {{ background: {hover}; border: 1px solid {accent}; }}
            QPushButton {{ color: {foreground}; background: transparent; border: 0; text-align: left; font-size: {round(16 * scale)}px; font-weight: 650; padding: 16px 16px 4px 16px; }}
            QPushButton:focus {{ border: 2px solid {accent}; border-radius: 8px; }}
            QLabel.tile-description {{ color: {muted}; font-size: {round(12 * scale)}px; padding: 0 16px 16px 16px; }}
        ''')

    def _open_preferences(self) -> None:
        dialog = PreferencesDialog(self.preferences, self)
        if not dialog.exec():
            return
        try:
            updated = dialog.value()
            apply_lxqt_preferences(updated)
            save_preferences(updated)
        except (OSError, ValueError) as error:
            QMessageBox.warning(self, 'Preferences not saved', f'Your preferences could not be fully applied. A panel or file-manager configuration may already have been updated; review the settings and retry. Details: {error}')
            return
        self.preferences = updated
        self._apply_preferences()
        QMessageBox.information(self, 'Preferences saved', 'Your Welcome appearance and LXQt panel/file-manager preferences have been saved. Close and reopen PCManFM-Qt to refresh its view. Log out and back in to apply the panel position. The reduced-motion option is saved for future integration.')

    def _show_installation_status(self) -> None:
        report = collect_installation_preflight()
        details = "\n".join(f"- {item}" for item in report["observations"])
        memory = report["memory_gib"]
        memory_text = f"{memory} GiB" if isinstance(memory, (int, float)) else str(memory)
        QMessageBox.information(
            self, "NexaOS installation status",
            "This image is a live preview, not an installer.\n\n"
            f"Architecture: {report['architecture']}\n"
            f"Firmware mode: {report['firmware_mode']}\n"
            f"Memory: {memory_text}\n\n"
            f"{details}\n\n"
            "No disks were enumerated or modified. Partitioning, formatting, "
            "bootloader changes, and installation actions are not available.",
        )

    def _choose_executable(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Choose a Windows application", str(Path.home()),
            "Windows executable (*.exe);;All files (*)",
        )
        if path:
            self.show_executable_preview(path)

    @staticmethod
    def executable_preview_text(path: str) -> str:
        # The path is display-only. It is never passed to a process or shell.
        name = safe_display_name(os.path.basename(path))
        return (
            f"Selected: {name}\n\n"
            "This NexaOS preview can identify the selected file only. "
            "Windows application execution is not available yet. "
            "No process was started and the selected file was not executed."
        )

    def show_executable_preview(self, path: str) -> None:
        QMessageBox.information(
            self, "Windows application preview",
            self.executable_preview_text(path),
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="NexaOS desktop welcome hub")
    parser.add_argument(
        "--self-test", action="store_true",
        help="construct the desktop UI and run non-execution smoke assertions",
    )
    args = parser.parse_args()
    app = QApplication(sys.argv[:1])
    window = NexaWelcome()
    if args.self_test:
        assert window.windowTitle() == "NexaOS Welcome"
        assert window.file_button is not None
        assert window.preview_button is not None
        assert window.task_manager_button is not None
        assert window.installation_button is not None
        assert window.preferences_button is not None
        assert window.preferences['schema_version'] == 2
        report = collect_installation_preflight()
        assert report['architecture']
        assert report['firmware_mode'] in ('UEFI', 'Legacy BIOS')
        assert report['installer_available'] is False
        assert report['disk_operations_performed'] is False
        preview = window.executable_preview_text("/tmp/example\n.exe")
        assert "example" in preview
        assert "\uFFFD.exe" in preview
        assert "execution is not available yet" in preview
        assert "No process was started" in preview
        assert "not executed" in preview
        manager = NexaTaskManager()
        assert manager.timer.interval() == 1200
        assert not manager.timer.isActive()
        manager.show()
        app.processEvents()
        assert manager.timer.isActive()
        manager.close()
        assert not manager.timer.isActive()
        # Exercise real directory enumeration only inside a disposable fixture.
        with tempfile.TemporaryDirectory(prefix="nexaos-browser-test-") as temporary:
            root = Path(temporary)
            (root / "Documents").mkdir()
            (root / "notes.txt").write_text("preview fixture", encoding="utf-8")
            (root / "demo.exe").write_bytes(b"not an executable; preview fixture only")
            (root / ".hidden").write_text("hidden fixture", encoding="utf-8")
            (root / "folder-link").symlink_to(root / "Documents", target_is_directory=True)
            reader = SafeDirectoryReader(root)
            entries, truncated = reader.list_entries(root)
            assert not truncated
            assert [entry.name for entry in entries] == ["Documents", "demo.exe", "folder-link", "notes.txt"]
            assert next(entry for entry in entries if entry.name == "folder-link").is_symlink
            assert [entry.name for entry in filter_entries(entries, "DOC")] == ["Documents"]
            assert [entry.name for entry in filter_entries(entries, "  ")] == [entry.name for entry in entries]
            descending = sort_entries(entries, 0, descending=True)
            assert descending[0].name == "Documents"
            assert [entry.name for entry in descending[1:]] == ["notes.txt", "folder-link", "demo.exe"]
            executable_entry = next(entry for entry in entries if entry.name == "demo.exe")
            command = build_controller_preview_request(reader, root, entries, executable_entry)
            assert command["action"] == "preview_selected"
            assert command["selected_relative_path"] == "demo.exe"
            assert command["snapshot"]["entries"][0]["kind"] == "directory"
            assert all(item["name"] != "folder-link" for item in command["snapshot"]["entries"])
            controller_binary = Path.cwd() / "target" / "release" / "nexa-desktop-controller"
            response = request_controller_preview(command, controller_binary)
            assert response["status"] == "preview_only"
            assert "no application process was started" in response["explanation"]
            try:
                reader.validate_directory(root / "folder-link")
            except OSError:
                pass
            else:
                raise AssertionError("browser followed a symbolic link")
            limited, truncated = SafeDirectoryReader(root, limit=1).list_entries(root)
            assert len(limited) == 1 and truncated
            visible, _ = reader.list_entries(root, show_hidden=True)
            assert ".hidden" in [entry.name for entry in visible]

            created = reader.create_directory(root, "Projects")
            assert created == root / "Projects" and created.is_dir()
            try:
                reader.create_directory(root, "Projects")
            except FileExistsError:
                pass
            else:
                raise AssertionError("browser allowed a duplicate folder name")
            for invalid_name in ("", ".", "..", "../outside", "nested\\\\folder", " bad", "bad "):
                try:
                    reader.create_directory(root, invalid_name)
                except ValueError:
                    pass
                else:
                    raise AssertionError(f"browser accepted invalid folder name: {invalid_name!r}")
            assert not (root.parent / "outside").exists()
            try:
                reader.create_directory(root / "folder-link", "escaped")
            except OSError:
                pass
            else:
                raise AssertionError("browser created a folder through a symbolic link")

            try:
                reader.validate_directory(root.parent)
            except PermissionError:
                pass
            else:
                raise AssertionError("browser allowed navigation outside its root")
            configured_browser = FileBrowserDialog(root=root, show_hidden=True, sort_descending=True)
            assert configured_browser.hidden_toggle.isChecked()
            assert configured_browser.sort_descending is True
            assert configured_browser.table.rowCount() == 6
            configured_browser.close()
            browser = FileBrowserDialog(root=root)
            assert browser.table.rowCount() == 5
            assert browser.new_folder_button.isEnabled()
            assert browser.current == root.resolve()
            browser.search_input.setText("DEMO")
            assert browser.table.rowCount() == 1
            assert browser.table.item(0, 0).text() == "demo.exe"
            browser.search_input.clear()
            assert browser.table.rowCount() == 5
            browser.sort_by_column(0)
            assert browser.table.item(0, 0).text() == "Projects"
            browser.sort_by_column(0)
            assert browser.table.item(0, 0).text() == "Documents"
            selected_index = browser.table.item(1, 0).data(Qt.ItemDataRole.UserRole)
            assert browser.entries[selected_index].name == browser.table.item(1, 0).text()
            browser.close()
        # The self-test creates no process and displays no modal dialog.
        return 0
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
