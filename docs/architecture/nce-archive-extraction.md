# NCE archive-member extraction policy

The compatibility crate now provides a bounded archive-member path validator and registry for future OS/runtime package extraction. It rejects absolute paths, traversal components, empty/dot components, backslash and drive/stream syntax, control characters, excessive path length/depth, duplicate names, case-insensitive collisions, symlinks, hard links, and special device/FIFO/socket entries.

This is a validation primitive only. It does not extract files or make path-string checks race-free. A production extractor must use a trusted destination directory descriptor, descriptor-relative creation (for example openat2 with restrictive resolution flags where supported), no-follow semantics, safe ownership/modes, bounded expanded size/file count, and atomic staging. It must reject links and mount escapes at the filesystem boundary even if this validator accepted a name.
