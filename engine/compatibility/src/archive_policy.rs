//! Archive-member path policy for future signed update/package extraction.
//!
//! This validates names and entry kinds only. It does not extract archives,
//! resolve filesystem races, create files, or replace descriptor-relative
//! extraction. The production extractor must operate beneath a trusted
//! directory descriptor and refuse symlinks and mount-point escapes.

use std::collections::BTreeSet;
use std::fmt;

pub const MAX_ARCHIVE_MEMBER_PATH_BYTES: usize = 4096;
pub const MAX_ARCHIVE_PATH_COMPONENTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveMemberKind {
    RegularFile,
    Directory,
    Symlink,
    HardLink,
    Device,
    Fifo,
    Socket,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchivePathError {
    EmptyPath,
    PathTooLong,
    AbsolutePath,
    UnsafeSeparator,
    InvalidComponent,
    TooManyComponents,
    UnsupportedEntryKind,
    DuplicatePath,
    CaseInsensitivePathCollision,
}

impl fmt::Display for ArchivePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EmptyPath => "archive member path is empty",
            Self::PathTooLong => "archive member path exceeds the size limit",
            Self::AbsolutePath => "absolute archive paths are forbidden",
            Self::UnsafeSeparator => "archive member uses an unsafe path separator",
            Self::InvalidComponent => "archive member contains an unsafe path component",
            Self::TooManyComponents => "archive member has too many path components",
            Self::UnsupportedEntryKind => "archive member type is not permitted",
            Self::DuplicatePath => "archive contains a duplicate member path",
            Self::CaseInsensitivePathCollision => "archive contains a case-insensitive path collision",
        };
        f.write_str(message)
    }
}
impl std::error::Error for ArchivePathError {}

#[derive(Debug, Default)]
pub struct ArchivePathRegistry {
    exact: BTreeSet<String>,
    folded: BTreeSet<String>,
}

impl ArchivePathRegistry {
    /// Validate and register one archive member before extraction.
    /// Directory entries may be repeated only if the archive format adapter
    /// deliberately normalizes them before calling this function.
    pub fn register(
        &mut self,
        path: &str,
        kind: ArchiveMemberKind,
    ) -> Result<(), ArchivePathError> {
        if !matches!(kind, ArchiveMemberKind::RegularFile | ArchiveMemberKind::Directory) {
            return Err(ArchivePathError::UnsupportedEntryKind);
        }
        let normalized = validate_archive_member_path(path)?;
        let folded = normalized.to_lowercase();
        if self.exact.contains(&normalized) {
            return Err(ArchivePathError::DuplicatePath);
        }
        if self.folded.contains(&folded) {
            return Err(ArchivePathError::CaseInsensitivePathCollision);
        }
        self.exact.insert(normalized);
        self.folded.insert(folded);
        Ok(())
    }
}

pub fn validate_archive_member_path(path: &str) -> Result<String, ArchivePathError> {
    if path.is_empty() {
        return Err(ArchivePathError::EmptyPath);
    }
    if path.len() > MAX_ARCHIVE_MEMBER_PATH_BYTES {
        return Err(ArchivePathError::PathTooLong);
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(ArchivePathError::AbsolutePath);
    }
    if path.contains('\\') || path.contains(':') || path.chars().any(char::is_control) {
        return Err(ArchivePathError::UnsafeSeparator);
    }
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    if trimmed.is_empty() {
        return Err(ArchivePathError::InvalidComponent);
    }
    let components = trimmed.split('/').collect::<Vec<_>>();
    if components.len() > MAX_ARCHIVE_PATH_COMPONENTS {
        return Err(ArchivePathError::TooManyComponents);
    }
    if components.iter().any(|component| {
        component.is_empty()
            || *component == "."
            || *component == ".."
            || component.ends_with('.')
            || component.ends_with(' ')
    }) {
        return Err(ArchivePathError::InvalidComponent);
    }
    Ok(components.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_safe_relative_paths() {
        assert_eq!(
            validate_archive_member_path("usr/lib/nexaos/runtime.so").unwrap(),
            "usr/lib/nexaos/runtime.so"
        );
        assert_eq!(
            validate_archive_member_path("usr/share/nexaos/").unwrap(),
            "usr/share/nexaos"
        );
    }

    #[test]
    fn rejects_traversal_absolute_and_platform_specific_paths() {
        for path in [
            "../etc/passwd",
            "usr/../../etc/shadow",
            "/etc/passwd",
            "\\server\\share\\file",
            "C:/Windows/system.ini",
            "usr\\lib\\payload.so",
            "usr/file:stream",
            "usr//file",
            "usr/./file",
        ] {
            assert!(validate_archive_member_path(path).is_err(), "accepted {path}");
        }
    }

    #[test]
    fn rejects_oversized_and_deep_paths() {
        assert_eq!(
            validate_archive_member_path(&"a".repeat(MAX_ARCHIVE_MEMBER_PATH_BYTES + 1)),
            Err(ArchivePathError::PathTooLong)
        );
        let deep = std::iter::repeat("x")
            .take(MAX_ARCHIVE_PATH_COMPONENTS + 1)
            .collect::<Vec<_>>()
            .join("/");
        assert_eq!(validate_archive_member_path(&deep), Err(ArchivePathError::TooManyComponents));
    }

    #[test]
    fn registry_rejects_duplicate_and_case_colliding_paths() {
        let mut registry = ArchivePathRegistry::default();
        registry.register("usr/lib/Nexa.so", ArchiveMemberKind::RegularFile).unwrap();
        assert_eq!(
            registry.register("usr/lib/Nexa.so", ArchiveMemberKind::RegularFile),
            Err(ArchivePathError::DuplicatePath)
        );
        assert_eq!(
            registry.register("usr/lib/nexa.so", ArchiveMemberKind::RegularFile),
            Err(ArchivePathError::CaseInsensitivePathCollision)
        );
    }

    #[test]
    fn rejects_links_and_special_files() {
        let mut registry = ArchivePathRegistry::default();
        for kind in [
            ArchiveMemberKind::Symlink,
            ArchiveMemberKind::HardLink,
            ArchiveMemberKind::Device,
            ArchiveMemberKind::Fifo,
            ArchiveMemberKind::Socket,
        ] {
            assert_eq!(
                registry.register("usr/lib/payload", kind),
                Err(ArchivePathError::UnsupportedEntryKind)
            );
        }
    }
}
