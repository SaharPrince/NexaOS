//! Minimal child environment construction for future NCE launches.
//!
//! Host environment variables are never copied wholesale. Only supervisor-
//! supplied, typed values are accepted; display/session-bus access must be
//! granted separately by the sandbox and broker.

use std::collections::BTreeMap;
use std::fmt;

pub const MAX_ENVIRONMENT_BYTES: usize = 8 * 1024;
pub const MAX_ENVIRONMENT_VALUE_BYTES: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchEnvironmentInput {
    /// Per-application home directory created by the trusted supervisor.
    pub private_home: String,
    /// Per-application temporary directory created by the trusted supervisor.
    pub private_temp: String,
    /// Optional locale selected by policy, not copied from arbitrary host state.
    pub locale: Option<String>,
    /// Optional timezone identifier selected by policy.
    pub timezone: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchEnvironmentError {
    InvalidPrivateDirectory(&'static str),
    InvalidLocale,
    InvalidTimezone,
    EnvironmentTooLarge,
}

impl fmt::Display for LaunchEnvironmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrivateDirectory(name) => {
                write!(f, "invalid private directory for {name}")
            }
            Self::InvalidLocale => write!(f, "invalid locale value"),
            Self::InvalidTimezone => write!(f, "invalid timezone value"),
            Self::EnvironmentTooLarge => write!(f, "constructed environment exceeds policy limit"),
        }
    }
}
impl std::error::Error for LaunchEnvironmentError {}

/// Constructs a small environment from explicit supervisor-owned values.
/// No API exists here to import arbitrary host variables.
pub fn build_launch_environment(
    input: &LaunchEnvironmentInput,
) -> Result<BTreeMap<String, String>, LaunchEnvironmentError> {
    if !valid_private_directory(&input.private_home) {
        return Err(LaunchEnvironmentError::InvalidPrivateDirectory("HOME"));
    }
    if !valid_private_directory(&input.private_temp) {
        return Err(LaunchEnvironmentError::InvalidPrivateDirectory("TMPDIR"));
    }
    if input.private_home == input.private_temp
        || input
            .private_home
            .starts_with(&format!("{}/", input.private_temp))
        || input
            .private_temp
            .starts_with(&format!("{}/", input.private_home))
    {
        return Err(LaunchEnvironmentError::InvalidPrivateDirectory(
            "overlapping HOME/TMPDIR",
        ));
    }

    let mut env: BTreeMap<String, String> = BTreeMap::new();
    env.insert("HOME".into(), input.private_home.clone());
    env.insert("TMPDIR".into(), input.private_temp.clone());
    env.insert("TMP".into(), input.private_temp.clone());
    env.insert("TEMP".into(), input.private_temp.clone());

    if let Some(locale) = &input.locale {
        if !valid_locale(locale) {
            return Err(LaunchEnvironmentError::InvalidLocale);
        }
        env.insert("LANG".into(), locale.clone());
    }
    if let Some(timezone) = &input.timezone {
        if !valid_timezone(timezone) {
            return Err(LaunchEnvironmentError::InvalidTimezone);
        }
        env.insert("TZ".into(), timezone.clone());
    }

    let total_bytes = env
        .iter()
        .map(|(key, value)| key.len() + value.len() + 2)
        .sum::<usize>();
    if total_bytes > MAX_ENVIRONMENT_BYTES {
        return Err(LaunchEnvironmentError::EnvironmentTooLarge);
    }
    Ok(env)
}

fn valid_private_directory(path: &str) -> bool {
    path.len() <= MAX_ENVIRONMENT_VALUE_BYTES
        && path.starts_with('/')
        && path != "/"
        && !path.ends_with('/')
        && !path.contains('\\')
        && !path.contains(':')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .skip(1)
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn valid_locale(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.@-".contains(&b))
}

fn valid_timezone(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('/')
        && !value.split('/').any(|part| part == ".." || part.is_empty())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.+-/".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> LaunchEnvironmentInput {
        LaunchEnvironmentInput {
            private_home: "/var/lib/nexa/apps/editor/home".into(),
            private_temp: "/var/lib/nexa/apps/editor/tmp".into(),
            locale: Some("en_US.UTF-8".into()),
            timezone: Some("Asia/Karachi".into()),
        }
    }

    #[test]
    fn builds_only_the_small_explicit_environment() {
        let env = build_launch_environment(&input()).unwrap();
        assert_eq!(env.get("HOME").unwrap(), "/var/lib/nexa/apps/editor/home");
        assert_eq!(env.get("TMPDIR").unwrap(), "/var/lib/nexa/apps/editor/tmp");
        assert_eq!(env.get("LANG").unwrap(), "en_US.UTF-8");
        assert_eq!(env.get("TZ").unwrap(), "Asia/Karachi");
        for forbidden in [
            "PATH",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "SSH_AUTH_SOCK",
            "DBUS_SESSION_BUS_ADDRESS",
            "XAUTHORITY",
            "WAYLAND_DISPLAY",
            "DISPLAY",
        ] {
            assert!(
                !env.contains_key(forbidden),
                "unexpected inherited variable: {forbidden}"
            );
        }
    }

    #[test]
    fn rejects_path_traversal_and_overlapping_private_directories() {
        let mut value = input();
        value.private_home = "/var/lib/nexa/../host".into();
        assert_eq!(
            build_launch_environment(&value),
            Err(LaunchEnvironmentError::InvalidPrivateDirectory("HOME"))
        );
        let mut value = input();
        value.private_temp = "/var/lib/nexa/apps/editor/home/tmp".into();
        assert_eq!(
            build_launch_environment(&value),
            Err(LaunchEnvironmentError::InvalidPrivateDirectory(
                "overlapping HOME/TMPDIR"
            ))
        );
    }

    #[test]
    fn rejects_invalid_locale_and_timezone() {
        let mut value = input();
        value.locale = Some("en_US.UTF-8;LD_PRELOAD=evil".into());
        assert_eq!(
            build_launch_environment(&value),
            Err(LaunchEnvironmentError::InvalidLocale)
        );
        let mut value = input();
        value.timezone = Some("../../etc/passwd".into());
        assert_eq!(
            build_launch_environment(&value),
            Err(LaunchEnvironmentError::InvalidTimezone)
        );
    }

    #[test]
    fn does_not_accept_arbitrary_host_environment_pairs() {
        let env = build_launch_environment(&input()).unwrap();
        assert!(env
            .keys()
            .all(|key| ["HOME", "TMPDIR", "TMP", "TEMP", "LANG", "TZ"].contains(&key.as_str())));
    }
}
