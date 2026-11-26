"""User-scoped NexaOS Welcome preferences with bounded JSON and atomic writes."""
from __future__ import annotations
import json
import os
import tempfile
from pathlib import Path
from typing import Any
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFormLayout, QLabel, QSlider, QVBoxLayout
PREFERENCES_SCHEMA_VERSION = 1
MAX_PREFERENCES_BYTES = 16 * 1024
ACCENT_COLORS = {"Blue": "#3478D4", "Violet": "#805AD5", "Teal": "#168C83", "Amber": "#B7791F"}
THEMES = ("Dark", "Light", "System")
DEFAULT_PREFERENCES: dict[str, Any] = {"schema_version": 1, "theme": "Dark", "accent": "Blue", "text_scale": 100, "reduce_motion": False}
class PreferencesError(ValueError):
    """Invalid or unsupported preference data."""

def preferences_path(config_dir: Path | None = None) -> Path:
    return (config_dir if config_dir is not None else Path.home() / ".config" / "nexaos") / "preferences.json"

def validate_preferences(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != set(DEFAULT_PREFERENCES):
        raise PreferencesError("preferences contain missing or unknown fields")
    if type(value["schema_version"]) is not int or value["schema_version"] != PREFERENCES_SCHEMA_VERSION:
        raise PreferencesError("unsupported preferences schema version")
    if value["theme"] not in THEMES or value["accent"] not in ACCENT_COLORS:
        raise PreferencesError("unsupported theme or accent")
    if type(value["text_scale"]) is not int or not 90 <= value["text_scale"] <= 125 or value["text_scale"] % 5:
        raise PreferencesError("text scale must be 90-125 in steps of 5")
    if type(value["reduce_motion"]) is not bool:
        raise PreferencesError("reduce_motion must be a boolean")
    return dict(value)

def load_preferences(config_dir: Path | None = None) -> dict[str, Any]:
    path = preferences_path(config_dir)
    try:
        if path.is_symlink():
            raise PreferencesError("preferences file is a symbolic link")
        raw = path.read_bytes()
        if len(raw) > MAX_PREFERENCES_BYTES:
            raise PreferencesError("preferences file exceeds size limit")
        return validate_preferences(json.loads(raw.decode("utf-8")))
    except FileNotFoundError:
        return dict(DEFAULT_PREFERENCES)
    except (OSError, UnicodeError, json.JSONDecodeError, PreferencesError):
        return dict(DEFAULT_PREFERENCES)

def save_preferences(value: dict[str, Any], config_dir: Path | None = None) -> Path:
    checked = validate_preferences(value)
    path = preferences_path(config_dir)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise PreferencesError("refusing to replace a symbolic-link preferences file")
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
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    return path

class PreferencesDialog(QDialog):
    def __init__(self, current: dict[str, Any], parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("NexaOS Preferences")
        self.setMinimumWidth(380)
        initial = validate_preferences(current)
        layout = QVBoxLayout(self)
        intro = QLabel("Personalize the NexaOS Welcome experience. These initial settings apply to this app, not every LXQt application.")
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
        self.reduce_motion = QCheckBox("Reduce decorative motion")
        self.reduce_motion.setChecked(initial["reduce_motion"])
        form.addRow("Accessibility", self.reduce_motion)
        layout.addLayout(form)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def value(self) -> dict[str, Any]:
        return validate_preferences({"schema_version": 1, "theme": self.theme.currentText(), "accent": self.accent.currentText(), "text_scale": self.scale.value(), "reduce_motion": self.reduce_motion.isChecked()})
