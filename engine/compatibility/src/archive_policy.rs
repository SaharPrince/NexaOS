//! Archive-member path policy for future signed update/package extraction.
//!
//! This validates names, entry kinds, and archive-internal path topology only.
//! It does not extract archives, resolve filesystem races, create files, or
//! replace descriptor-relative extraction. The production extractor must
//! operate beneath a trusted directory descriptor and refuse symlinks and
//! mount-point escapes.

use std::collections::BTreeMap;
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
            Self::CaseInsensitivePathCollision => {
                "archive contains a case-insensitive path collision"
            }
            Self::ParentNotDirectory => "archive member has a parent path that is not a directory",
            Self::PathKindConflict => {
                "archive member conflicts with an existing file or directory path"
            }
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
        if !matches!(
            kind,
            ArchiveMemberKind::RegularFile | ArchiveMemberKind::Directory
        ) {
            return Err(ArchivePathError::UnsupportedEntryKind);
        }

        if kind == ArchiveMemberKind::RegularFile && path.ends_with('/') {
            return Err(ArchivePathError::InvalidComponent);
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

/// Trusted local extraction limits. These values must be selected by the OS
/// release policy, never copied from an untrusted archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveResourceLimits {
    pub max_entries: u64,
    pub max_single_file_bytes: u64,
    pub max_total_uncompressed_bytes: u64,
    pub max_compression_ratio: u64,
}

impl Default for ArchiveResourceLimits {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            max_single_file_bytes: 2 * 1024 * 1024 * 1024,
            max_total_uncompressed_bytes: 8 * 1024 * 1024 * 1024,
            max_compression_ratio: 200,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveResourceError {
    InvalidLimits,
    EntryLimitExceeded,
    SingleFileLimitExceeded { declared: u64, limit: u64 },
    TotalSizeLimitExceeded { declared: u64, limit: u64 },
    InvalidSizeMetadata,
    CompressionRatioExceeded,
    CounterOverflow,
    StreamSizeExceeded,
    StreamSizeMismatch,
    StreamAborted,
    Path(ArchivePathError),
}

impl fmt::Display for ArchiveResourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("archive resource limits must all be non-zero"),
            Self::EntryLimitExceeded => f.write_str("archive contains more entries than permitted"),
            Self::SingleFileLimitExceeded { declared, limit } => write!(
                f,
                "archive member size {declared} exceeds per-file limit {limit}"
            ),
            Self::TotalSizeLimitExceeded { declared, limit } => write!(
                f,
                "archive expanded size {declared} exceeds total limit {limit}"
            ),
            Self::InvalidSizeMetadata => {
                f.write_str("archive directory or file size metadata is invalid")
            }
            Self::CompressionRatioExceeded => {
                f.write_str("archive member compression ratio exceeds the configured limit")
            }
            Self::CounterOverflow => f.write_str("archive resource accounting overflowed"),
            Self::StreamSizeExceeded => {
                f.write_str("archive member stream exceeded its declared size")
            }
            Self::StreamSizeMismatch => {
                f.write_str("archive member stream did not match its declared size")
            }
            Self::StreamAborted => {
                f.write_str("archive stream accounting is aborted after a prior member failure")
            }
            Self::Path(error) => write!(f, "archive path validation failed: {error}"),
        }
    }
}
impl std::error::Error for ArchiveResourceError {}

/// Combined path-topology and resource-budget preflight for archive members.
/// It performs no filesystem operations or extraction.
#[derive(Debug)]
pub struct ArchiveValidationState {
    paths: ArchivePathRegistry,
    limits: ArchiveResourceLimits,
    entries_seen: u64,
    total_uncompressed_bytes: u64,
}

impl ArchiveValidationState {
    pub fn new(limits: ArchiveResourceLimits) -> Result<Self, ArchiveResourceError> {
        if limits.max_entries == 0
            || limits.max_single_file_bytes == 0
            || limits.max_total_uncompressed_bytes == 0
            || limits.max_compression_ratio == 0
        {
            return Err(ArchiveResourceError::InvalidLimits);
        }
        Ok(Self {
            paths: ArchivePathRegistry::default(),
            limits,
            entries_seen: 0,
            total_uncompressed_bytes: 0,
        })
    }

    /// Atomically validate one entry against path topology and aggregate
    /// resource limits. Size values are the archive's compressed and expanded
    /// byte counts; the caller must independently enforce actual streamed byte
    /// counts while extracting.
    pub fn register_member(
        &mut self,
        path: &str,
        kind: ArchiveMemberKind,
        compressed_bytes: u64,
        uncompressed_bytes: u64,
    ) -> Result<(), ArchiveResourceError> {
        let next_entries = self
            .entries_seen
            .checked_add(1)
            .ok_or(ArchiveResourceError::CounterOverflow)?;
        if next_entries > self.limits.max_entries {
            return Err(ArchiveResourceError::EntryLimitExceeded);
        }

        match kind {
            ArchiveMemberKind::RegularFile => {
                if uncompressed_bytes > self.limits.max_single_file_bytes {
                    return Err(ArchiveResourceError::SingleFileLimitExceeded {
                        declared: uncompressed_bytes,
                        limit: self.limits.max_single_file_bytes,
                    });
                }
                if uncompressed_bytes > 0 {
                    if compressed_bytes == 0 {
                        return Err(ArchiveResourceError::InvalidSizeMetadata);
                    }
                    if uncompressed_bytes
                        > compressed_bytes.saturating_mul(self.limits.max_compression_ratio)
                    {
                        return Err(ArchiveResourceError::CompressionRatioExceeded);
                    }
                }
            }
            ArchiveMemberKind::Directory => {
                if compressed_bytes != 0 || uncompressed_bytes != 0 {
                    return Err(ArchiveResourceError::InvalidSizeMetadata);
                }
            }
            _ => {
                return Err(ArchiveResourceError::Path(
                    ArchivePathError::UnsupportedEntryKind,
                ))
            }
        }

        let next_total = self
            .total_uncompressed_bytes
            .checked_add(uncompressed_bytes)
            .ok_or(ArchiveResourceError::CounterOverflow)?;
        if next_total > self.limits.max_total_uncompressed_bytes {
            return Err(ArchiveResourceError::TotalSizeLimitExceeded {
                declared: next_total,
                limit: self.limits.max_total_uncompressed_bytes,
            });
        }

        // Path registration is the only remaining fallible operation. Budget
        // counters are updated only after it succeeds, so rejected members
        // cannot consume capacity or partially mutate accounting.
        self.paths
            .register(path, kind)
            .map_err(ArchiveResourceError::Path)?;
        self.entries_seen = next_entries;
        self.total_uncompressed_bytes = next_total;
        Ok(())
    }

    pub fn entries_seen(&self) -> u64 {
        self.entries_seen
    }

    pub fn total_uncompressed_bytes(&self) -> u64 {
        self.total_uncompressed_bytes
    }
}

/// Actual-byte accounting for one archive extraction operation.
///
/// The decoder adapter must report member payload bytes (excluding container
/// headers). This guard checks observed compressed and expanded byte counts
/// against the untrusted header declarations and a trusted aggregate limit.
/// It does not decompress, write files, or make the staging destination safe.
#[derive(Debug)]
pub struct ArchiveStreamBudget {
    limits: ArchiveResourceLimits,
    actual_uncompressed_bytes: u64,
    failed: bool,
}

impl ArchiveStreamBudget {
    pub fn new(limits: ArchiveResourceLimits) -> Result<Self, ArchiveResourceError> {
        ArchiveValidationState::new(limits)?;
        Ok(Self {
            limits,
            actual_uncompressed_bytes: 0,
            failed: false,
        })
    }

    /// Begin accounting one regular-file member after its path has passed
    /// ArchiveValidationState::register_member.
    pub fn begin_member(
        &mut self,
        declared_compressed_bytes: u64,
        declared_uncompressed_bytes: u64,
    ) -> Result<ArchiveMemberStream<'_>, ArchiveResourceError> {
        if self.failed {
            return Err(ArchiveResourceError::StreamAborted);
        }
        if declared_uncompressed_bytes > self.limits.max_single_file_bytes {
            return Err(ArchiveResourceError::SingleFileLimitExceeded {
                declared: declared_uncompressed_bytes,
                limit: self.limits.max_single_file_bytes,
            });
        }
        if declared_uncompressed_bytes > 0 {
            if declared_compressed_bytes == 0 {
                return Err(ArchiveResourceError::InvalidSizeMetadata);
            }
            if declared_uncompressed_bytes
                > declared_compressed_bytes.saturating_mul(self.limits.max_compression_ratio)
            {
                return Err(ArchiveResourceError::CompressionRatioExceeded);
            }
        }
        let projected = self
            .actual_uncompressed_bytes
            .checked_add(declared_uncompressed_bytes)
            .ok_or(ArchiveResourceError::CounterOverflow)?;
        if projected > self.limits.max_total_uncompressed_bytes {
            return Err(ArchiveResourceError::TotalSizeLimitExceeded {
                declared: projected,
                limit: self.limits.max_total_uncompressed_bytes,
            });
        }

        Ok(ArchiveMemberStream {
            budget: self,
            declared_compressed_bytes,
            declared_uncompressed_bytes,
            actual_compressed_bytes: 0,
            actual_uncompressed_bytes: 0,
            completed: false,
        })
    }

    pub fn actual_uncompressed_bytes(&self) -> u64 {
        self.actual_uncompressed_bytes
    }
}

/// A single member's observed stream counters. The mutable borrow ensures
/// members are accounted sequentially and prevents concurrent budget bypass.
#[derive(Debug)]
pub struct ArchiveMemberStream<'a> {
    budget: &'a mut ArchiveStreamBudget,
    declared_compressed_bytes: u64,
    declared_uncompressed_bytes: u64,
    actual_compressed_bytes: u64,
    actual_uncompressed_bytes: u64,
    completed: bool,
}

impl ArchiveMemberStream<'_> {
    pub fn record_compressed_bytes(&mut self, bytes: u64) -> Result<(), ArchiveResourceError> {
        if self.budget.failed {
            return Err(ArchiveResourceError::StreamAborted);
        }
        let Some(next) = self.actual_compressed_bytes.checked_add(bytes) else {
            self.budget.failed = true;
            return Err(ArchiveResourceError::CounterOverflow);
        };
        if next > self.declared_compressed_bytes {
            self.budget.failed = true;
            return Err(ArchiveResourceError::StreamSizeExceeded);
        }
        self.actual_compressed_bytes = next;
        Ok(())
    }

    pub fn record_uncompressed_bytes(&mut self, bytes: u64) -> Result<(), ArchiveResourceError> {
        if self.budget.failed {
            return Err(ArchiveResourceError::StreamAborted);
        }
        let Some(member_next) = self.actual_uncompressed_bytes.checked_add(bytes) else {
            self.budget.failed = true;
            return Err(ArchiveResourceError::CounterOverflow);
        };
        if member_next > self.declared_uncompressed_bytes {
            self.budget.failed = true;
            return Err(ArchiveResourceError::StreamSizeExceeded);
        }
        let Some(total_next) = self.budget.actual_uncompressed_bytes.checked_add(bytes) else {
            self.budget.failed = true;
            return Err(ArchiveResourceError::CounterOverflow);
        };
        if total_next > self.budget.limits.max_total_uncompressed_bytes {
            self.budget.failed = true;
            return Err(ArchiveResourceError::TotalSizeLimitExceeded {
                declared: total_next,
                limit: self.budget.limits.max_total_uncompressed_bytes,
            });
        }
        self.actual_uncompressed_bytes = member_next;
        self.budget.actual_uncompressed_bytes = total_next;
        Ok(())
    }

    /// Require exact agreement with both declared member sizes before the
    /// extractor may publish or retain this member in its private staging area.
    pub fn finish(mut self) -> Result<(), ArchiveResourceError> {
        if self.budget.failed {
            self.completed = true;
            return Err(ArchiveResourceError::StreamAborted);
        }
        if self.actual_compressed_bytes != self.declared_compressed_bytes
            || self.actual_uncompressed_bytes != self.declared_uncompressed_bytes
        {
            self.budget.failed = true;
            self.completed = true;
            return Err(ArchiveResourceError::StreamSizeMismatch);
        }
        self.completed = true;
        Ok(())
    }
}

impl Drop for ArchiveMemberStream<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.budget.failed = true;
        }
    }
}

#[cfg(test)]
mod resource_budget_tests {
    use super::*;

    #[test]
    fn enforces_entry_file_and_total_expansion_limits() {
        let limits = ArchiveResourceLimits {
            max_entries: 2,
            max_single_file_bytes: 10,
            max_total_uncompressed_bytes: 12,
            max_compression_ratio: 10,
        };
        let mut state = ArchiveValidationState::new(limits).unwrap();
        state
            .register_member("bin", ArchiveMemberKind::Directory, 0, 0)
            .unwrap();
        state
            .register_member("bin/a", ArchiveMemberKind::RegularFile, 2, 10)
            .unwrap();
        assert_eq!(state.total_uncompressed_bytes(), 10);
        assert!(matches!(
            state.register_member("bin/b", ArchiveMemberKind::RegularFile, 1, 3),
            Err(ArchiveResourceError::EntryLimitExceeded)
        ));
        assert_eq!(state.entries_seen(), 2);
        assert_eq!(state.total_uncompressed_bytes(), 10);
    }

    #[test]
    fn rejects_compression_bombs_and_zero_compressed_nonempty_files() {
        let limits = ArchiveResourceLimits {
            max_entries: 10,
            max_single_file_bytes: 1024,
            max_total_uncompressed_bytes: 2048,
            max_compression_ratio: 5,
        };
        let mut state = ArchiveValidationState::new(limits).unwrap();
        assert_eq!(
            state.register_member("huge.bin", ArchiveMemberKind::RegularFile, 1, 6),
            Err(ArchiveResourceError::CompressionRatioExceeded)
        );
        assert_eq!(
            state.register_member("empty-source.bin", ArchiveMemberKind::RegularFile, 0, 1),
            Err(ArchiveResourceError::InvalidSizeMetadata)
        );
        assert_eq!(state.entries_seen(), 0);
    }

    #[test]
    fn failed_path_registration_does_not_consume_budget() {
        let mut state = ArchiveValidationState::new(ArchiveResourceLimits::default()).unwrap();
        state
            .register_member("opt/runtime", ArchiveMemberKind::RegularFile, 4, 4)
            .unwrap();
        assert!(matches!(
            state.register_member("opt/runtime/child", ArchiveMemberKind::RegularFile, 1, 1),
            Err(ArchiveResourceError::Path(
                ArchivePathError::ParentNotDirectory
            ))
        ));
        assert_eq!(state.entries_seen(), 1);
        assert_eq!(state.total_uncompressed_bytes(), 4);
    }

    #[test]
    fn actual_member_stream_must_match_declared_compressed_and_expanded_sizes() {
        let mut budget = ArchiveStreamBudget::new(ArchiveResourceLimits {
            max_entries: 4,
            max_single_file_bytes: 16,
            max_total_uncompressed_bytes: 24,
            max_compression_ratio: 8,
        })
        .unwrap();
        let mut member = budget.begin_member(4, 12).unwrap();
        member.record_compressed_bytes(2).unwrap();
        member.record_compressed_bytes(2).unwrap();
        member.record_uncompressed_bytes(5).unwrap();
        member.record_uncompressed_bytes(7).unwrap();
        member.finish().unwrap();
        assert_eq!(budget.actual_uncompressed_bytes(), 12);
    }

    #[test]
    fn actual_stream_overrun_and_truncation_fail_closed() {
        let limits = ArchiveResourceLimits {
            max_entries: 4,
            max_single_file_bytes: 16,
            max_total_uncompressed_bytes: 24,
            max_compression_ratio: 8,
        };
        let mut overrun_budget = ArchiveStreamBudget::new(limits).unwrap();
        let mut overrun = overrun_budget.begin_member(2, 8).unwrap();
        assert_eq!(
            overrun.record_compressed_bytes(3),
            Err(ArchiveResourceError::StreamSizeExceeded)
        );

        let mut short_budget = ArchiveStreamBudget::new(limits).unwrap();
        let mut short = short_budget.begin_member(2, 8).unwrap();
        short.record_compressed_bytes(2).unwrap();
        short.record_uncompressed_bytes(7).unwrap();
        assert_eq!(
            short.finish(),
            Err(ArchiveResourceError::StreamSizeMismatch)
        );
    }

    #[test]
    fn incomplete_or_failed_member_poisoned_the_entire_stream_budget() {
        let limits = ArchiveResourceLimits {
            max_entries: 4,
            max_single_file_bytes: 16,
            max_total_uncompressed_bytes: 24,
            max_compression_ratio: 8,
        };
        let mut dropped_budget = ArchiveStreamBudget::new(limits).unwrap();
        {
            let mut partial = dropped_budget.begin_member(4, 8).unwrap();
            partial.record_compressed_bytes(2).unwrap();
            partial.record_uncompressed_bytes(4).unwrap();
        }
        assert!(matches!(
            dropped_budget.begin_member(2, 2),
            Err(ArchiveResourceError::StreamAborted)
        ));

        let mut failed_budget = ArchiveStreamBudget::new(limits).unwrap();
        let mut failed = failed_budget.begin_member(1, 1).unwrap();
        assert_eq!(
            failed.record_uncompressed_bytes(2),
            Err(ArchiveResourceError::StreamSizeExceeded)
        );
        drop(failed);
        assert!(matches!(
            failed_budget.begin_member(1, 1),
            Err(ArchiveResourceError::StreamAborted)
        ));
    }

    #[test]
    fn aggregate_actual_expansion_limit_is_enforced_across_members() {
        let mut budget = ArchiveStreamBudget::new(ArchiveResourceLimits {
            max_entries: 4,
            max_single_file_bytes: 8,
            max_total_uncompressed_bytes: 10,
            max_compression_ratio: 8,
        })
        .unwrap();
        let mut first = budget.begin_member(2, 6).unwrap();
        first.record_compressed_bytes(2).unwrap();
        first.record_uncompressed_bytes(6).unwrap();
        first.finish().unwrap();

        let mut second = budget.begin_member(1, 5).unwrap();
        second.record_compressed_bytes(1).unwrap();
        assert_eq!(
            second.record_uncompressed_bytes(5),
            Err(ArchiveResourceError::TotalSizeLimitExceeded {
                declared: 11,
                limit: 10
            })
        );
    }

    #[test]
    fn rejects_directory_with_nonzero_size_metadata() {
        let mut state = ArchiveValidationState::new(ArchiveResourceLimits::default()).unwrap();
        assert_eq!(
            state.register_member("usr", ArchiveMemberKind::Directory, 0, 1),
            Err(ArchiveResourceError::InvalidSizeMetadata)
        );
        assert_eq!(state.entries_seen(), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_directory_marker_on_regular_file_entries() {
        let mut registry = ArchivePathRegistry::default();
        assert_eq!(
            registry.register("usr/bin/tool/", ArchiveMemberKind::RegularFile),
            Err(ArchivePathError::InvalidComponent)
        );
        assert_eq!(
            registry.register("usr/bin/tool/", ArchiveMemberKind::Directory),
            Ok(())
        );
    }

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
            assert!(
                validate_archive_member_path(path).is_err(),
                "accepted {path}"
            );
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
        assert_eq!(
            validate_archive_member_path(&deep),
            Err(ArchivePathError::TooManyComponents)
        );
    }

    #[test]
    fn registry_rejects_duplicate_and_case_colliding_paths_at_any_depth() {
        let mut registry = ArchivePathRegistry::default();
        registry
            .register("usr/lib/Nexa.so", ArchiveMemberKind::RegularFile)
            .unwrap();
        assert_eq!(
            registry.register("usr/lib/Nexa.so", ArchiveMemberKind::RegularFile),
            Err(ArchivePathError::DuplicatePath)
        );
        assert_eq!(
            registry.register("usr/lib/nexa.so", ArchiveMemberKind::RegularFile),
            Err(ArchivePathError::CaseInsensitivePathCollision)
        );

        let mut parents = ArchivePathRegistry::default();
        parents
            .register("Share/one.dat", ArchiveMemberKind::RegularFile)
            .unwrap();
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
        registry
            .register("opt/runtime", ArchiveMemberKind::RegularFile)
            .unwrap();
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
        registry
            .register("opt/item", ArchiveMemberKind::RegularFile)
            .unwrap();
        assert_eq!(
            registry.register("opt/item/child", ArchiveMemberKind::RegularFile),
            Err(ArchivePathError::ParentNotDirectory)
        );
        // The failed registration must not have created a conflicting "opt"
        // prefix or otherwise poisoned subsequent valid members.
        assert!(registry
            .register("opt/other", ArchiveMemberKind::RegularFile)
            .is_ok());
    }
}
