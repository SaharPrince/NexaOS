//! Validated, shell-free command description for a future reviewed runtime adapter.
//!
//! This module does not open paths, resolve symlinks, authenticate runtime files,
//! create a process, or establish a sandbox. Its output is data for a future
//! adapter; it is never launch authorization.

use std::fmt;
use std::path::PathBuf;

pub const MAX_RUNTIME_PATH_BYTES: usize = 4096;
pub const MAX_RUNTIME_ARGUMENTS: usize = 128;
pub const MAX_RUNTIME_ARGUMENT_BYTES: usize = 4096;
pub const MAX_RUNTIME_ARGUMENTS_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeInvocationError {
    InvalidPath,
    PathTooLong,
    TooManyArguments,
    ArgumentTooLong,
    ArgumentsTooLarge,
    ArgumentContainsNul,
}

impl fmt::Display for RuntimeInvocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidPath => "runtime invocation paths must be normalized absolute paths",
            Self::PathTooLong => "runtime invocation path exceeds the configured limit",
            Self::TooManyArguments => "runtime invocation contains too many arguments",
            Self::ArgumentTooLong => "runtime invocation argument exceeds the configured limit",
            Self::ArgumentsTooLarge => "runtime invocation arguments exceed the total size limit",
            Self::ArgumentContainsNul => "runtime invocation argument contains a NUL byte",
        };
        f.write_str(message)
    }
}

impl std::error::Error for RuntimeInvocationError {}

/// A bounded command description. Paths and arguments remain separate values;
/// callers must pass them to a process API directly and must never join them
/// into a shell command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeInvocationPlan {
    entrypoint: PathBuf,
    working_directory: PathBuf,
    arguments: Vec<String>,
}

impl RuntimeInvocationPlan {
    /// Build a data-only invocation plan. The executable path is appended as
    /// one distinct argument after the caller-supplied fixed runtime arguments.
    pub fn new(
        entrypoint: &str,
        working_directory: &str,
        executable: &str,
        runtime_arguments: &[String],
    ) -> Result<Self, RuntimeInvocationError> {
        let entrypoint = validate_absolute_path(entrypoint)?;
        let working_directory = validate_absolute_path(working_directory)?;
        let executable_argument = executable.to_owned();
        let executable = validate_absolute_path(executable)?;

        if runtime_arguments.len() >= MAX_RUNTIME_ARGUMENTS {
            return Err(RuntimeInvocationError::TooManyArguments);
        }

        // execve accounts for each argument's terminating NUL byte. Include
        // those bytes so a vector exactly at the configured limit cannot exceed
        // the policy budget once the kernel receives it.
        let mut total_bytes = executable_argument.len().saturating_add(1);
        let mut arguments = Vec::with_capacity(runtime_arguments.len() + 1);
        for argument in runtime_arguments {
            if argument.as_bytes().contains(&0) {
                return Err(RuntimeInvocationError::ArgumentContainsNul);
            }
            if argument.len() > MAX_RUNTIME_ARGUMENT_BYTES {
                return Err(RuntimeInvocationError::ArgumentTooLong);
            }
            total_bytes = total_bytes.saturating_add(argument.len()).saturating_add(1);
            arguments.push(argument.clone());
        }
        if total_bytes > MAX_RUNTIME_ARGUMENTS_BYTES {
            return Err(RuntimeInvocationError::ArgumentsTooLarge);
        }
        arguments.push(executable_argument);

        Ok(Self {
            entrypoint,
            working_directory,
            arguments,
        })
    }

    pub fn entrypoint(&self) -> &std::path::Path {
        &self.entrypoint
    }

    pub fn working_directory(&self) -> &std::path::Path {
        &self.working_directory
    }

    pub fn arguments(&self) -> &[String] {
        &self.arguments
    }
}

fn validate_absolute_path(value: &str) -> Result<PathBuf, RuntimeInvocationError> {
    if value.len() > MAX_RUNTIME_PATH_BYTES {
        return Err(RuntimeInvocationError::PathTooLong);
    }
    if !value.starts_with('/')
        || value == "/"
        || value.contains('\\')
        || value.contains(':')
        || value.chars().any(char::is_control)
    {
        return Err(RuntimeInvocationError::InvalidPath);
    }

    let mut components = value[1..].split('/');
    if components
        .clone()
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(RuntimeInvocationError::InvalidPath);
    }
    if components.next().is_none() {
        return Err(RuntimeInvocationError::InvalidPath);
    }
    Ok(PathBuf::from(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_plan(args: &[String]) -> Result<RuntimeInvocationPlan, RuntimeInvocationError> {
        RuntimeInvocationPlan::new(
            "/usr/lib/nexa/runtime/wine",
            "/var/lib/nexa/apps/example",
            "/home/user/Downloads/example.exe",
            args,
        )
    }

    #[test]
    fn preserves_arguments_as_distinct_values_without_shell_interpolation() {
        let args = vec![
            "--some-option".into(),
            "value with spaces;$(touch nope)".into(),
        ];
        let plan = make_plan(&args).unwrap();
        assert_eq!(
            plan.arguments(),
            &[
                "--some-option",
                "value with spaces;$(touch nope)",
                "/home/user/Downloads/example.exe",
            ]
        );
        assert_eq!(
            plan.entrypoint().to_string_lossy(),
            "/usr/lib/nexa/runtime/wine"
        );
    }

    #[test]
    fn rejects_relative_and_traversal_paths() {
        for path in [
            "relative/runtime",
            "/opt/nexa/../untrusted",
            "/opt//runtime",
            "/opt/./runtime",
        ] {
            assert_eq!(
                validate_absolute_path(path),
                Err(RuntimeInvocationError::InvalidPath)
            );
        }
    }

    #[test]
    fn rejects_root_and_windows_style_paths() {
        for path in ["/", "C:\\Windows\\wine", "/opt/nexa:runtime"] {
            assert_eq!(
                validate_absolute_path(path),
                Err(RuntimeInvocationError::InvalidPath)
            );
        }
    }

    #[test]
    fn bounds_argument_count_size_and_nul_bytes() {
        assert_eq!(
            make_plan(&vec!["x".into(); MAX_RUNTIME_ARGUMENTS]),
            Err(RuntimeInvocationError::TooManyArguments)
        );
        assert_eq!(
            make_plan(&vec!["x".repeat(MAX_RUNTIME_ARGUMENT_BYTES + 1)]),
            Err(RuntimeInvocationError::ArgumentTooLong)
        );
        assert_eq!(
            make_plan(&vec!["bad\0argument".into()]),
            Err(RuntimeInvocationError::ArgumentContainsNul)
        );
    }

    #[test]
    fn argument_budget_includes_each_kernel_terminating_nul() {
        let executable = "/home/user/Downloads/example.exe";
        let mut args = vec!["x".repeat(MAX_RUNTIME_ARGUMENT_BYTES); 15];
        let final_len =
            MAX_RUNTIME_ARGUMENTS_BYTES - executable.len() - 15 * MAX_RUNTIME_ARGUMENT_BYTES;
        args.push("x".repeat(final_len));

        // The string payload alone is exactly at the limit. The terminating
        // NUL bytes make the actual exec argument payload exceed it.
        assert_eq!(
            RuntimeInvocationPlan::new(
                "/usr/lib/nexa/runtime/wine",
                "/var/lib/nexa/apps/example",
                executable,
                &args,
            ),
            Err(RuntimeInvocationError::ArgumentsTooLarge)
        );
    }

    #[test]
    fn rejects_total_argument_size_over_limit() {
        let args = vec!["x".repeat(MAX_RUNTIME_ARGUMENT_BYTES); 16];
        assert_eq!(
            make_plan(&args),
            Err(RuntimeInvocationError::ArgumentsTooLarge)
        );
    }
}
