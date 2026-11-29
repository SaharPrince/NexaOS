//! Bounded, versioned user-level desktop preferences.
//!
//! This is a data model only. Applying preferences to the desktop session,
//! writing files, changing system services, or modifying security settings is
//! handled by separate, least-privilege components.

use serde::{Deserialize, Serialize};
use std::fmt;

pub const DESKTOP_PREFERENCES_SCHEMA_VERSION: u32 = 1;
pub const MAX_DESKTOP_PREFERENCES_BYTES: usize = 64 * 1024;
pub const MAX_WALLPAPER_PATH_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanelEdge {
    Top,
    Bottom,
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskbarLabelMode {
    IconsOnly,
    Labels,
    Combined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusPolicy {
    ClickToFocus,
    FocusFollowsPointer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileSortOrder {
    Name,
    Modified,
    Size,
    Type,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FileSortDirection {
    #[default]
    Ascending,
    Descending,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppearancePreferences {
    pub theme: ThemeMode,
    pub accent_color: String,
    pub wallpaper_relative_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelPreferences {
    pub edge: PanelEdge,
    pub icon_size: u8,
    pub auto_hide: bool,
    pub show_workspaces: bool,
    pub taskbar_labels: TaskbarLabelMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowPreferences {
    pub focus_policy: FocusPolicy,
    pub snap_assist: bool,
    pub animations: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessibilityPreferences {
    pub high_contrast: bool,
    pub reduce_motion: bool,
    pub text_scale_percent: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileManagerPreferences {
    pub show_hidden_files: bool,
    pub confirm_before_delete: bool,
    pub sort_order: FileSortOrder,
    #[serde(default)]
    pub sort_direction: FileSortDirection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopPreferences {
    pub schema_version: u32,
    pub appearance: AppearancePreferences,
    pub panel: PanelPreferences,
    pub windows: WindowPreferences,
    pub accessibility: AccessibilityPreferences,
    pub file_manager: FileManagerPreferences,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopPreferencesError {
    InputTooLarge,
    InvalidJson,
    UnsupportedSchemaVersion(u32),
    InvalidAccentColor,
    InvalidWallpaperPath,
    InvalidPanelIconSize,
    InvalidTextScale,
}

impl fmt::Display for DesktopPreferencesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge => write!(f, "desktop preferences exceed the size limit"),
            Self::InvalidJson => write!(f, "invalid desktop preferences JSON"),
            Self::UnsupportedSchemaVersion(version) => {
                write!(f, "unsupported desktop preferences schema: {version}")
            }
            Self::InvalidAccentColor => {
                write!(f, "accent color must be a six-digit hexadecimal color")
            }
            Self::InvalidWallpaperPath => write!(f, "wallpaper path must be a safe relative path"),
            Self::InvalidPanelIconSize => {
                write!(f, "panel icon size is outside the supported range")
            }
            Self::InvalidTextScale => write!(f, "text scale is outside the supported range"),
        }
    }
}
impl std::error::Error for DesktopPreferencesError {}

impl Default for DesktopPreferences {
    fn default() -> Self {
        Self {
            schema_version: DESKTOP_PREFERENCES_SCHEMA_VERSION,
            appearance: AppearancePreferences {
                theme: ThemeMode::System,
                accent_color: "#3478D4".into(),
                wallpaper_relative_path: None,
            },
            panel: PanelPreferences {
                edge: PanelEdge::Bottom,
                icon_size: 40,
                auto_hide: false,
                show_workspaces: true,
                taskbar_labels: TaskbarLabelMode::Combined,
            },
            windows: WindowPreferences {
                focus_policy: FocusPolicy::ClickToFocus,
                snap_assist: true,
                animations: true,
            },
            accessibility: AccessibilityPreferences {
                high_contrast: false,
                reduce_motion: false,
                text_scale_percent: 100,
            },
            file_manager: FileManagerPreferences {
                show_hidden_files: false,
                confirm_before_delete: true,
                sort_order: FileSortOrder::Name,
                sort_direction: FileSortDirection::Ascending,
            },
        }
    }
}

impl DesktopPreferences {
    pub fn validate(&self) -> Result<(), DesktopPreferencesError> {
        if self.schema_version != DESKTOP_PREFERENCES_SCHEMA_VERSION {
            return Err(DesktopPreferencesError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }
        let color = self.appearance.accent_color.as_bytes();
        if color.len() != 7 || color[0] != b'#' || !color[1..].iter().all(u8::is_ascii_hexdigit) {
            return Err(DesktopPreferencesError::InvalidAccentColor);
        }
        if let Some(path) = &self.appearance.wallpaper_relative_path {
            if !valid_wallpaper_path(path) {
                return Err(DesktopPreferencesError::InvalidWallpaperPath);
            }
        }
        if !(16..=96).contains(&self.panel.icon_size) {
            return Err(DesktopPreferencesError::InvalidPanelIconSize);
        }
        if !(80..=200).contains(&self.accessibility.text_scale_percent) {
            return Err(DesktopPreferencesError::InvalidTextScale);
        }
        Ok(())
    }
}

pub fn parse_desktop_preferences_json(
    input: &str,
) -> Result<DesktopPreferences, DesktopPreferencesError> {
    if input.len() > MAX_DESKTOP_PREFERENCES_BYTES {
        return Err(DesktopPreferencesError::InputTooLarge);
    }
    let preferences: DesktopPreferences =
        serde_json::from_str(input).map_err(|_| DesktopPreferencesError::InvalidJson)?;
    preferences.validate()?;
    Ok(preferences)
}

fn valid_wallpaper_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_WALLPAPER_PATH_BYTES
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_preferences_are_valid_and_conservative() {
        let preferences = DesktopPreferences::default();
        assert!(preferences.validate().is_ok());
        assert!(preferences.file_manager.confirm_before_delete);
        assert_eq!(preferences.accessibility.text_scale_percent, 100);
    }

    #[test]
    fn rejects_invalid_colors_and_unsafe_wallpaper_paths() {
        let mut preferences = DesktopPreferences::default();
        preferences.appearance.accent_color = "blue".into();
        assert_eq!(
            preferences.validate(),
            Err(DesktopPreferencesError::InvalidAccentColor)
        );
        let mut preferences = DesktopPreferences::default();
        preferences.appearance.wallpaper_relative_path = Some("../../etc/shadow".into());
        assert_eq!(
            preferences.validate(),
            Err(DesktopPreferencesError::InvalidWallpaperPath)
        );
        let mut preferences = DesktopPreferences::default();
        preferences.appearance.wallpaper_relative_path = Some("/etc/passwd".into());
        assert_eq!(
            preferences.validate(),
            Err(DesktopPreferencesError::InvalidWallpaperPath)
        );
    }

    #[test]
    fn rejects_extreme_ui_scaling_and_panel_sizes() {
        let mut preferences = DesktopPreferences::default();
        preferences.accessibility.text_scale_percent = 500;
        assert_eq!(
            preferences.validate(),
            Err(DesktopPreferencesError::InvalidTextScale)
        );
        let mut preferences = DesktopPreferences::default();
        preferences.panel.icon_size = 255;
        assert_eq!(
            preferences.validate(),
            Err(DesktopPreferencesError::InvalidPanelIconSize)
        );
    }

    #[test]
    fn file_sort_direction_defaults_for_older_schema_one_payloads() {
        let mut value = serde_json::to_value(DesktopPreferences::default()).unwrap();
        value["file_manager"]
            .as_object_mut()
            .unwrap()
            .remove("sort_direction");
        let parsed = parse_desktop_preferences_json(&value.to_string()).unwrap();
        assert_eq!(
            parsed.file_manager.sort_direction,
            FileSortDirection::Ascending
        );
    }

    #[test]
    fn parser_is_bounded_and_rejects_unknown_fields() {
        let oversized = " ".repeat(MAX_DESKTOP_PREFERENCES_BYTES + 1);
        assert_eq!(
            parse_desktop_preferences_json(&oversized),
            Err(DesktopPreferencesError::InputTooLarge)
        );
        let mut value = serde_json::to_value(DesktopPreferences::default()).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::Value::Bool(true));
        assert_eq!(
            parse_desktop_preferences_json(&value.to_string()),
            Err(DesktopPreferencesError::InvalidJson)
        );
    }
}
