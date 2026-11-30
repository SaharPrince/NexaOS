# Transactional payload staging

NexaOS payload transfer uses a bounded streaming verifier. The production SHA-256 entry point reads no more than the fixed 64 KiB buffer at a time, checks the locally configured maximum size, requires the exact authenticated byte length, rejects trailing bytes, and compares the computed SHA-256 with the expected package digest.

## Transaction lifecycle

The transactional API accepts a `TransactionalPayloadSink` implementation and applies this state sequence:

1. **Private staging:** payload bytes are written to a newly created staging object that is not visible to launchers or applications.
2. **Verification:** the stream must reach the exact declared length, the source must reach EOF within its own finite timeout, and the computed SHA-256 must match.
3. **Commit:** only after verification does the API call `commit`. Implementations must publish atomically. If commit returns an error, the payload must remain unpublished.
4. **Discard:** any read, write, size, length, digest, flush, or commit error causes the API to call `discard`. A discard failure is surfaced separately as `StagingDiscardFailed`; callers must treat that staging object as quarantined and must never make it launchable.

The lower-level `stream_verify_and_stage` function remains available for specialized adapters, but it does not own cleanup. Production installers should prefer `stream_verify_and_stage_transactional_sha256`.

## Filesystem adapter requirements

A future filesystem implementation must:

- Create a new private staging object exclusively, beneath a trusted directory descriptor.
- Use descriptor-relative operations and reject symlinks, mount escapes, and path substitution.
- Keep staging inaccessible to application launch and runtime selection.
- Ensure `commit` is atomic on the target filesystem and cannot expose a partial payload.
- Ensure a failed commit leaves the staged object unpublished and still discardable.
- Ensure `discard` removes all staged bytes; if cleanup cannot be confirmed, persist a quarantine/recovery record and fail closed.
- Flush file contents and the containing directory as required by the selected filesystem durability model.
- Enforce a finite source read timeout; generic Rust `Read` cannot impose one.

## Security boundary and non-goals

This layer verifies payload bytes against a supplied digest. It does **not** authenticate the manifest or the digest's origin, verify TUF metadata or signatures, validate SBOM/provenance evidence, extract archives, install a runtime, update boot slots, or launch applications. The expected digest and size must come from authenticated release metadata, while the configured maximum must come from trusted local policy.

No production filesystem staging adapter is implemented yet. The current tests use an in-memory transactional sink to exercise commit/discard behavior and failure handling.

## Failure-path regression coverage

The transactional failure suite exercises staging write failure, staging flush failure, source read failure after a partial transfer, and trailing bytes. Each case asserts that discard runs and no staged bytes remain. These fault-injection tests validate the wrapper contract; they do not substitute for filesystem-adapter or crash-consistency tests.
