"""User-scoped NexaOS Welcome preferences with bounded JSON and atomic writes."""
from __future__ import annotations
import configparser
import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Any
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFormLayout, QLabel, QSlider, QVBoxLayout
PREFERENCES_SCHEMA_VERSION = 2
MAX_PREFERENCES_BYTES = 16 * 1024
ACCENT_COLORS = {"Blue": "#3478D4", "Violet": "#805AD5", "Teal": "#168C83", "Amber": "#B7791F"}
THEMES = ("Dark", "Light", "System")
DEFAULT_PREFERENCES: dict[str, Any] = {"schema_version": 2, "theme": "Dark", "accent": "Blue", "text_scale": 100, "reduce_motion": False, "panel_position": "Bottom", "file_manager_show_hidden": False, "file_manager_confirm_delete": True, "file_manager_sort_order": "ascending"}
LEGACY_V1_KEYS = {"schema_version", "theme", "accent", "text_scale", "reduce_motion"}
PANEL_POSITIONS = ("Bottom", "Top", "Left", "Right")
SORT_ORDERS = ("ascending", "descending")
MAX_LXQT_CONFIG_BYTES = 65536

# Translation boundary for the Rust desktop-shell JSON contract. This does not
# imply an IPC connection or apply settings outside the existing user config.
def to_desktop_shell_preferences(value: dict[str, Any]) -> dict[str, Any]:
    checked = validate_preferences(value)
    return {
        "schema_version": 1,
        "appearance": {
            "theme": checked["theme"].lower(),
            "accent_color": ACCENT_COLORS[checked["accent"]],
            "wallpaper_relative_path": None,
        },
        "panel": {
            "edge": checked["panel_position"].lower(),
            "icon_size": 40,
            "auto_hide": False,
            "show_workspaces": True,
            "taskbar_labels": "combined",
        },
        "windows": {
            "focus_policy": "click_to_focus",
            "snap_assist": True,
            "animations": not checked["reduce_motion"],
        },
        "accessibility": {
            "high_contrast": False,
            "reduce_motion": checked["reduce_motion"],
            "text_scale_percent": checked["text_scale"],
        },
        "file_manager": {
            "show_hidden_files": checked["file_manager_show_hidden"],
            "confirm_before_delete": checked["file_manager_confirm_delete"],
            "sort_order": "name",
            "sort_direction": checked["file_manager_sort_order"],
        },
    }
class PreferencesError(ValueError):
    """Invalid or unsupported preference data."""

def _reject_symlinked_components(path: Path) -> None:
    """Reject symlinks in existing path components before touching user config."""
    absolute = path.absolute()
    for component in reversed((absolute, *absolute.parents)):
        try:
            if component.is_symlink():
                raise PreferencesError(f'refusing symbolic-link path component: {component}')
        except OSError as error:
            raise PreferencesError(f'cannot inspect configuration path: {component}') from error

def _read_bounded_regular_file(path: Path, limit: int) -> bytes:
    """Read a bounded regular file without following a final-component symlink or blocking on a FIFO."""
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise PreferencesError(f'cannot safely open configuration file: {path}') from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise PreferencesError(f'configuration path is not a regular file: {path}')
        if metadata.st_size > limit:
            raise PreferencesError(f'configuration file exceeds size limit: {path}')
        chunks = bytearray()
        while len(chunks) <= limit:
            chunk = os.read(descriptor, min(8192, limit + 1 - len(chunks)))
            if not chunk:
                break
            chunks.extend(chunk)
        if len(chunks) > limit:
            raise PreferencesError(f'configuration file exceeds size limit: {path}')
        return bytes(chunks)
    finally:
        os.close(descriptor)

def _sync_directory(directory: Path) -> None:
    """Persist the directory entry update where the platform supports directory fsync."""
    flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
    descriptor = os.open(directory, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)

def preferences_path(config_dir: Path | None = None) -> Path:
    return (config_dir if config_dir is not None else Path.home() / ".config" / "nexaos") / "preferences.json"

def validate_preferences(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != set(DEFAULT_PREFERENCES):
        raise PreferencesError("preferences contain missing or unknown fields")
    if type(value["schema_version"]) is not int or value["schema_version"] != PREFERENCES_SCHEMA_VERSION:
        raise PreferencesError("unsupported preferences schema version")
    if not isinstance(value["theme"], str) or value["theme"] not in THEMES:
        raise PreferencesError("unsupported theme")
    if not isinstance(value["accent"], str) or value["accent"] not in ACCENT_COLORS:
        raise PreferencesError("unsupported accent")
    if type(value["text_scale"]) is not int or not 90 <= value["text_scale"] <= 125 or value["text_scale"] % 5:
        raise PreferencesError("text scale must be 90-125 in steps of 5")
    if type(value["reduce_motion"]) is not bool:
        raise PreferencesError("reduce_motion must be a boolean")
    if value["panel_position"] not in PANEL_POSITIONS:
        raise PreferencesError("unsupported LXQt panel position")
    if type(value["file_manager_show_hidden"]) is not bool:
        raise PreferencesError("file_manager_show_hidden must be a boolean")
    if type(value["file_manager_confirm_delete"]) is not bool:
        raise PreferencesError("file_manager_confirm_delete must be a boolean")
    if value["file_manager_sort_order"] not in SORT_ORDERS:
        raise PreferencesError("unsupported file manager sort order")
    return dict(value)

def load_preferences(config_dir: Path | None = None) -> dict[str, Any]:
    path = preferences_path(config_dir)
    try:
        _reject_symlinked_components(path)
        raw = _read_bounded_regular_file(path, MAX_PREFERENCES_BYTES)
        decoded = json.loads(raw.decode("utf-8"))
        if isinstance(decoded, dict) and type(decoded.get("schema_version")) is int and decoded.get("schema_version") == 1 and set(decoded) == LEGACY_V1_KEYS:
            migrated = dict(DEFAULT_PREFERENCES)
            migrated.update(decoded)
            migrated["schema_version"] = PREFERENCES_SCHEMA_VERSION
            decoded = migrated
        return validate_preferences(decoded)
    except FileNotFoundError:
        return dict(DEFAULT_PREFERENCES)
    except (OSError, UnicodeError, json.JSONDecodeError, PreferencesError):
        return dict(DEFAULT_PREFERENCES)

def save_preferences(value: dict[str, Any], config_dir: Path | None = None) -> Path:
    checked = validate_preferences(value)
    path = preferences_path(config_dir)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _reject_symlinked_components(path)
    payload = (json.dumps(checked, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(payload) > MAX_PREFERENCES_BYTES:
        raise PreferencesError("preferences file exceeds size limit")
    fd, temporary = tempfile.mkstemp(prefix=".preferences-", suffix=".tmp", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        _sync_directory(path.parent)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    return path

def _read_lxqt_config(path: Path, *, global_section: bool = False) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    parser.optionxform = str
    _reject_symlinked_components(path)
    if path.exists():
        raw = _read_bounded_regular_file(path, MAX_LXQT_CONFIG_BYTES)
        try:
            source = raw.decode('utf-8')
            parser.read_string(('[General]\n' + source) if global_section else source)
        except (UnicodeError, configparser.Error) as error:
            raise PreferencesError(f'invalid LXQt configuration: {path}') from error
    return parser

def _atomic_write_config(path: Path, parser: configparser.ConfigParser, *, global_section: bool = False) -> None:
    from io import StringIO
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _reject_symlinked_components(path)
    output = StringIO()
    parser.write(output)
    rendered = output.getvalue()
    if global_section:
        rendered = rendered.replace('[General]\n', '', 1)
    payload = rendered.encode('utf-8')
    if len(payload) > MAX_LXQT_CONFIG_BYTES:
        raise PreferencesError(f'LXQt configuration exceeds size limit: {path}')
    fd, temporary = tempfile.mkstemp(prefix='.nexaos-lxqt-', suffix='.tmp', dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        _sync_directory(path.parent)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise

def apply_lxqt_preferences(value: dict[str, Any], config_root: Path | None = None) -> tuple[Path, Path]:
    checked = validate_preferences(value)
    root = config_root if config_root is not None else Path.home() / '.config'
    panel_path = root / 'lxqt' / 'panel.conf'
    file_manager_path = root / 'pcmanfm-qt' / 'lxqt' / 'settings.conf'
    panel = _read_lxqt_config(panel_path, global_section=True)
    if not panel.has_section('panel1'):
        raise PreferencesError('LXQt panel profile is missing [panel1]')
    panel.set('panel1', 'position', checked['panel_position'])
    file_manager = _read_lxqt_config(file_manager_path)
    for section in ('Behavior', 'Desktop', 'FolderView'):
        if not file_manager.has_section(section):
            file_manager.add_section(section)
    file_manager.set('Behavior', 'ConfirmDelete', str(checked['file_manager_confirm_delete']).lower())
    hidden = str(checked['file_manager_show_hidden']).lower()
    file_manager.set('Desktop', 'ShowHidden', hidden)
    file_manager.set('FolderView', 'ShowHidden', hidden)
    file_manager.set('FolderView', 'SortOrder', checked['file_manager_sort_order'])
    _atomic_write_config(panel_path, panel, global_section=True)
    _atomic_write_config(file_manager_path, file_manager)
    return panel_path, file_manager_path

class PreferencesDialog(QDialog):
    def __init__(self, current: dict[str, Any], parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("NexaOS Preferences")
        self.setMinimumWidth(380)
        initial = validate_preferences(current)
        layout = QVBoxLayout(self)
        intro = QLabel("Personalize NexaOS Welcome and selected user-level LXQt panel and PCManFM-Qt settings. Theme, accent, and text scaling affect Welcome only.")
        intro.setWordWrap(True)
        layout.addWidget(intro)
        form = QFormLayout()
        self.theme = QComboBox()
        self.theme.addItems(THEMES)
        self.theme.setCurrentText(initial["theme"])
        form.addRow("Theme", self.theme)
        self.accent = QComboBox()
        self.accent.addItems(ACCENT_COLORS.keys())
        self.accent.setCurrentText(initial["accent"])
        form.addRow("Accent colour", self.accent)
        self.scale = QSlider(Qt.Orientation.Horizontal)
        self.scale.setRange(90, 125)
        self.scale.setSingleStep(5)
        self.scale.setValue(initial["text_scale"])
        self.scale_label = QLabel(f"{self.scale.value()}%")
        self.scale.valueChanged.connect(lambda value: self.scale_label.setText(f"{value}%"))
        scale_layout = QVBoxLayout()
        scale_layout.addWidget(self.scale)
        scale_layout.addWidget(self.scale_label)
        form.addRow("Text size", scale_layout)
        self.reduce_motion = QCheckBox("Reduce decorative motion (Welcome app only)")
        self.reduce_motion.setChecked(initial["reduce_motion"])
        form.addRow("Accessibility", self.reduce_motion)
        self.panel_position = QComboBox()
        self.panel_position.addItems(PANEL_POSITIONS)
        self.panel_position.setCurrentText(initial["panel_position"])
        form.addRow("LXQt panel position", self.panel_position)
        self.show_hidden = QCheckBox("Show hidden files")
        self.show_hidden.setChecked(initial["file_manager_show_hidden"])
        form.addRow("File manager", self.show_hidden)
        self.confirm_delete = QCheckBox("Confirm before deleting files")
        self.confirm_delete.setChecked(initial["file_manager_confirm_delete"])
        form.addRow("Deletion safety", self.confirm_delete)
        self.sort_order = QComboBox()
        self.sort_order.addItems(SORT_ORDERS)
        self.sort_order.setCurrentText(initial["file_manager_sort_order"])
        form.addRow("File sorting", self.sort_order)
        layout.addLayout(form)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def value(self) -> dict[str, Any]:
        return validate_preferences({
            "schema_version": PREFERENCES_SCHEMA_VERSION,
            "theme": self.theme.currentText(),
            "accent": self.accent.currentText(),
            "text_scale": self.scale.value(),
            "reduce_motion": self.reduce_motion.isChecked(),
            "panel_position": self.panel_position.currentText(),
            "file_manager_show_hidden": self.show_hidden.isChecked(),
            "file_manager_confirm_delete": self.confirm_delete.isChecked(),
            "file_manager_sort_order": self.sort_order.currentText(),
        })
