# Rust TUF client evaluation for NexaOS

**Status:** candidate evaluation; no TUF client dependency is integrated.
**Research date:** 2026-11-29.

## Decision

Use `sigstore-tuf` as the leading candidate for a controlled integration prototype, but do not yet treat it as an approved production dependency. Do not integrate `tough` as the sole NexaOS verifier while its published documentation states that delegated roles are not supported.

The candidate must pass the acceptance checks below against one exact published crate version before it is added to the workspace or lockfile. This decision does not enable updates, downloads, installation, or execution.

## Candidate comparison

### `sigstore-tuf`

The current crate documentation describes a Rust TUF client with:
- TUF-compatible canonical JSON and key handling;
- sequential root chaining;
- timestamp, snapshot, and top-level targets verification;
- delegated-target discovery with pre-order depth-first traversal, terminating-role handling, path/hash-prefix matching, and a traversal bound;
- expiry and anti-rollback checks in the trusted metadata state machine;
- per-role metadata byte limits and a root-rotation bound;
- pluggable repository transport and a filesystem metadata cache that re-verifies cached metadata from the pinned bootstrap root.

These capabilities align more closely with NexaOS's need to isolate runtime publishers through delegated target namespaces.

**Important payload limitation:** the documented `Updater::download_target` returns a complete `Vec<u8>`; its documentation explicitly says the target is buffered in memory up to a configured maximum before digest verification. The repository transport contract also returns bounded byte buffers rather than a streaming reader. This is unsuitable as the direct download path for large OS/runtime payloads on low-memory machines.

If adopted, use the library for TUF metadata refresh and delegated target authorization only. Build a separately reviewed streaming payload path that:
1. obtains a `TargetFile` only after successful TUF refresh and delegation resolution;
2. accepts only the exact repository-relative target path and authenticated target description;
3. streams into a newly created private staging file with a strict byte ceiling;
4. computes the required digest(s) over the exact bytes while writing;
5. rejects excess bytes, early EOF, unsupported hash algorithms, and digest mismatch;
6. does not expose or promote staged bytes until verification succeeds.

The streaming path must not invent its own metadata authorization or signature logic. It consumes only target descriptions returned by the verified TUF state machine.

### `tough`

The published `tough` documentation says it follows TUF 1.0.0 but does not yet support delegated roles (or TAP 3 / TAP 4). That is a material gap for NexaOS's role separation: runtime delegations must not gain authority over base OS targets. It is therefore not sufficient as the sole client for the current NexaOS policy.

## Version and integration cautions

The documentation pages available during this review did not all resolve to the same crate version: the crate landing page showed 0.17.0, while some individual API pages showed earlier versions. Do not copy APIs from mixed-version pages or select a floating `latest` dependency.

Before adding a dependency:
- pin one exact published version and inspect that exact release's source and manifest;
- confirm its MSRV and compatibility with the workspace's supported Rust toolchain;
- inspect transitive dependencies, feature flags, platform support, license metadata, and security advisories;
- review its release history and maintainer/security response process;
- confirm the exact APIs for pinned-root bootstrap, root rotation, expiry, delegated targets, rollback state, target hash algorithms, and metadata persistence;
- add Cargo.lock only through Cargo's resolver, never by hand;
- run the full focused TUF conformance and adversarial test set during the single planned consolidated test cycle.

## NexaOS integration boundary

The TUF client is responsible for repository metadata authenticity and target authorization. NexaOS remains responsible for:
- authenticated bootstrap-root provisioning and recovery;
- durable, crash-safe metadata/version state under a system-owned location;
- fixed update-start time and a documented trusted-clock recovery policy;
- exact product/channel/architecture/component policy;
- provenance and SBOM verification where required;
- bounded streaming payload verification;
- race-resistant archive extraction and atomic installation;
- trusted anti-rollback security-epoch persistence;
- final install and launch authorization.

A successful TUF target lookup must not by itself mark a runtime installable. No user-writable cache, application process, mirror response, or release-manifest signature field may replace the pinned trust root or durable trusted metadata state.

## Acceptance gates before production use

- [ ] Exact crate version and source reviewed; dependency and license review recorded.
- [ ] TUF interoperability tests pass for NexaOS repository metadata, including delegated roles and root rotations.
- [ ] Negative tests cover expired metadata, rollback, wrong thresholds, malformed canonical JSON, unknown keys/algorithms, delegation cycles/depth, terminating roles, and path/hash-prefix mismatches.
- [ ] Metadata cache tampering, partial writes, concurrent writers, and process interruption cannot bypass verification.
- [ ] Bootstrap root and durable trusted state are provisioned and recovered through an authenticated OS mechanism.
- [ ] Large targets use bounded streaming to disk; no full-payload in-memory buffering.
- [ ] Payload digest, safe extraction, provenance, SBOM, and install transaction gates are independently implemented and tested.
- [ ] No update/install/launch path can fall back to unsigned or unverified content.

Until every required gate is accepted, NexaOS update and runtime installation remain disabled.
