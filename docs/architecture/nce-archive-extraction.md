# NCE archive-member extraction policy

The compatibility crate provides a bounded archive-member path validator and registry for future OS/runtime package extraction.

## Checks performed before extraction

The path validator rejects:

- Absolute paths, traversal components, empty/dot components, backslash and drive/stream syntax, and control characters.
- Excessive path length or component depth.
- Symlinks, hard links, devices, FIFOs, sockets, and all entry kinds other than regular files and directories.

The registry additionally tracks implicit parent directories and rejects:

- Duplicate explicit members.
- Case-insensitive path collisions at every path depth, including parent-directory spelling.
- A regular file used as a parent directory.
- A regular file replacing a directory implied by an earlier descendant.
- File/directory kind conflicts.
- Partial registry mutation when a candidate member is rejected.

An archive may list a parent directory explicitly after a descendant has implied it; that explicit directory entry confirms the parent once. Repeating it is still a duplicate. This accommodates common archive ordering without permitting a file/directory collision.

## Security boundary

This is a validation primitive only. It does not extract files, authenticate an archive, verify payload digests, or make path-string checks race-free. A production extractor must still:

- Operate beneath a trusted destination directory descriptor.
- Use descriptor-relative creation (for example, `openat2` with restrictive resolution flags where supported) and no-follow semantics.
- Reject symlinks and mount escapes at the filesystem boundary even if this validator accepted a name.
- Enforce bounded expanded size, member count, per-file size, and total extraction time.
- Compare actual per-member compressed and expanded payload byte counts with the archive's declared sizes; reject overruns, truncation, and aggregate expansion beyond the trusted limit.

The compatibility crate now includes an `ArchiveStreamBudget` and a sequential per-member accounting guard. After the path/metadata preflight, the decoder adapter reports compressed payload bytes and emitted uncompressed bytes as they are processed. The guard rejects bytes beyond declared sizes and enforces the aggregate expanded-byte ceiling; `finish()` requires exact agreement with both declarations. A mismatch, stream error, or dropped unfinished member poisons the accounting object so no later member can be started. The entire private extraction staging area must be discarded, not partially published.

This is still accounting glue, not an archive decoder or extractor. The decoder adapter must define precisely which bytes count as member payload (excluding archive headers), enforce read/decompression deadlines, and stop processing immediately on any accounting error.
- Apply safe ownership and modes; do not preserve untrusted archive ownership, setuid/setgid bits, or special permissions.
- Extract into a private staging directory and publish atomically only after complete verification.
- Verify the signed manifest and every payload digest before installation.

The registry's case-collision check uses Rust lowercase conversion; it is a conservative archive consistency check, not a substitute for the target filesystem's own name-resolution rules. The extractor must still use a single well-defined target filesystem and validate actual destination behavior.

No archive extraction or runtime installation is enabled by this change.
