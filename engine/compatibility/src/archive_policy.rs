//! Archive-member path policy for future signed update/package extraction.
//!
//! This validates names, entry kinds, and archive-internal path topology only.
//! It does not extract archives, resolve filesystem races, create files, or
//! replace descriptor-relative extraction. The production extractor must
//! operate beneath a trusted directory descriptor and refuse symlinks and
//! mount-point escapes.

use std::collections::{BTreeMap, BTreeSet};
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
    ParentNotDirectory,
    PathKindConflict,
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
            Self::ParentNotDirectory => "archive member has a parent path that is not a directory",
            Self::PathKindConflict => "archive member conflicts with an existing file or directory path",
        };
        f.write_str(message)
    }
}
impl std::error::Error for ArchivePathError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegisteredNodeKind {
    /// A parent directory implied by a previously registered descendant.
    ImplicitDirectory,
    ExplicitDirectory,
    RegularFile,
}

#[derive(Debug, Default)]
pub struct ArchivePathRegistry {
    /// Exact path to node kind, including implicit parent directories.
    exact: BTreeMap<String, RegisteredNodeKind>,
    /// Lowercased path to exact spelling; checks case collisions at every level.
    folded: BTreeMap<String, String>,
}

impl ArchivePathRegistry {
    /// Validate and register one archive member before extraction.
    ///
    /// Parent directories may be implicit. A later explicit directory entry
    /// may confirm an implicit parent once; duplicate explicit entries remain
    /// rejected. Registration is atomic: a rejected member changes no state.
    pub fn register(
        &mut self,
        path: &str,
        kind: ArchiveMemberKind,
    ) -> Result<(), ArchivePathError> {
        if !matches!(kind, ArchiveMemberKind::RegularFile | ArchiveMemberKind::Directory) {
            return Err(ArchivePathError::UnsupportedEntryKind);
        }

        let normalized = validate_archive_member_path(path)?;
        let components = normalized.split('/').collect::<Vec<_>>();
        let mut prefixes = Vec::with_capacity(components.len());
        let mut current = String::new();
        for (index, component) in components.iter().enumerate() {
            if index > 0 {
                current.push('/');
            }
            current.push_str(component);
            prefixes.push((current.clone(), index + 1 == components.len()));
        }

        // Preflight every path prefix before mutating either registry map.
        for (prefix, is_final) in &prefixes {
            let folded = prefix.to_lowercase();
            if let Some(existing_spelling) = self.folded.get(&folded) {
                if existing_spelling != prefix {
                    return Err(ArchivePathError::CaseInsensitivePathCollision);
                }
            }

            match self.exact.get(prefix) {
                Some(RegisteredNodeKind::RegularFile) if !is_final => {
                    return Err(ArchivePathError::ParentNotDirectory);
                }
                Some(RegisteredNodeKind::ImplicitDirectory) if *is_final => {
                    if kind == ArchiveMemberKind::RegularFile {
                        return Err(ArchivePathError::PathKindConflict);
                    }
                }
                Some(_) if *is_final => return Err(ArchivePathError::DuplicatePath),
                _ => {}
            }
        }

        // All checks passed; now commit the complete set of implicit parents
        // and the explicit member. No partial registration is possible.
        for (prefix, is_final) in prefixes {
            let node_kind = if is_final {
                match kind {
                    ArchiveMemberKind::RegularFile => RegisteredNodeKind::RegularFile,
                    ArchiveMemberKind::Directory => RegisteredNodeKind::ExplicitDirectory,
                    _ => unreachable!("entry kind was validated above"),
                }
            } else {
                RegisteredNodeKind::ImplicitDirectory
            };

            if is_final {
                self.exact.insert(prefix.clone(), node_kind);
            } else {
                self.exact
                    .entry(prefix.clone())
                    .or_insert(RegisteredNodeKind::ImplicitDirectory);
            }
            self.folded.entry(prefix.to_lowercase()).or_insert(prefix);
        }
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
            "\\\\server\\share\\file",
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
    fn registry_rejects_duplicate_and_case_colliding_paths_at_any_depth() {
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

        let mut parents = ArchivePathRegistry::default();
        parents.register("Share/one.dat", ArchiveMemberKind::RegularFile).unwrap();
        assert_eq!(
            parents.register("share/two.dat", ArchiveMemberKind::RegularFile),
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

    #[test]
    fn rejects_file_as_parent_and_file_directory_conflicts() {
        let mut registry = ArchivePathRegistry::default();
        registry.register("opt/runtime", ArchiveMemberKind::RegularFile).unwrap();
        assert_eq!(
            registry.register("opt/runtime/payload.so", ArchiveMemberKind::RegularFile),
            Err(ArchivePathError::ParentNotDirectory)
        );

        let mut reverse_order = ArchivePathRegistry::default();
        reverse_order
            .register("opt/runtime/payload.so", ArchiveMemberKind::RegularFile)
            .unwrap();
        assert_eq!(
            reverse_order.register("opt/runtime", ArchiveMemberKind::RegularFile),
            Err(ArchivePathError::PathKindConflict)
        );
        assert!(reverse_order
            .register("opt/runtime", ArchiveMemberKind::Directory)
            .is_ok());
        assert_eq!(
            reverse_order.register("opt/runtime", ArchiveMemberKind::Directory),
            Err(ArchivePathError::DuplicatePath)
        );
    }

    #[test]
    fn explicit_directory_can_confirm_implicit_parent_once() {
        let mut registry = ArchivePathRegistry::default();
        registry
            .register("usr/share/nexaos/data.bin", ArchiveMemberKind::RegularFile)
            .unwrap();
        registry
            .register("usr/share/nexaos", ArchiveMemberKind::Directory)
            .unwrap();
        assert_eq!(
            registry.register("usr/share/nexaos", ArchiveMemberKind::Directory),
            Err(ArchivePathError::DuplicatePath)
        );
    }

    #[test]
    fn rejected_registration_does_not_leave_partial_parent_entries() {
        let mut registry = ArchivePathRegistry::default();
        registry.register("opt/item", ArchiveMemberKind::RegularFile).unwrap();
        assert_eq!(
            registry.register("opt/item/child", ArchiveMemberKind::RegularFile),
            Err(ArchivePathError::ParentNotDirectory)
        );
        // The failed registration must not have created a conflicting "opt"
        // prefix or otherwise poisoned subsequent valid members.
        assert!(registry.register("opt/other", ArchiveMemberKind::RegularFile).is_ok());
    }
}
