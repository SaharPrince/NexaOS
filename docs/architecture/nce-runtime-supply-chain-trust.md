# NCE runtime and update supply-chain trust architecture

**Status:** architecture decision; implementation is not enabled.
**Research date:** 2026-11-28.

## Decision

Use a layered trust model instead of treating a single Ed25519 signature field or a SHA-256 checksum as a complete software-update security system:

1. **TUF is the authority for update-repository metadata and target authorization.** Its root, targets, snapshot, and timestamp roles separate trust and publication responsibilities. Use threshold signatures for high-impact roles, expiring metadata, consistent snapshots, and persistent rollback state.
2. **SLSA/in-toto provenance is evidence about how a build was produced.** Verify the artifact subject digest, expected canonical source repository, trusted builder identity, build type, and externally controlled build parameters. A provenance file is not itself an authorization to install.
3. **Sigstore is a suitable signature/transparency ecosystem for provenance and release attestations where upstream projects publish compatible bundles.** Verify the expected signer identity and OIDC issuer (or an explicitly pinned key policy), not merely that some cryptographic signature is mathematically valid.
4. **NexaOS policy remains the final authorization layer.** It decides whether a particular runtime component is allowed for a product, channel, architecture, version, license/redistribution decision, and security policy.
5. **Payload verification and safe installation are separate mandatory gates.** Verify bounded size and digest before extraction; then use a race-resistant descriptor-relative extractor, private staging, and atomic publication.

TUF, SLSA, and Sigstore solve related but different problems. Do not substitute one for another:
- TUF protects update metadata and target selection against repository compromise, rollback, freeze, mix-and-match, and key-compromise scenarios when implemented according to its specification.
- SLSA provenance describes the build process and dependencies; consumers must actively verify it against preconfigured expectations.
- Sigstore provides identity-oriented signing and transparency infrastructure; it does not decide whether NexaOS should trust a particular runtime or update channel.
- A SHA-256 digest proves byte equality with an expected digest. It does not establish who produced the expected digest or whether the software is appropriate.

## Why the existing release manifest is not sufficient

The current `release_manifest.rs` parser validates bounded JSON structure, package identities, dependency graph shape, SHA-256 text shape, release sequence fields, and a signature-envelope shape. It does not:
- verify a cryptographic signature;
- establish a signer or builder identity;
- authenticate the metadata that supplied the expected digest;
- enforce TUF metadata version/expiration/threshold rules;
- persist trusted metadata versions or a security epoch;
- hash downloaded payload bytes;
- verify SBOM or provenance references;
- prevent filesystem races during extraction or installation.

The `signature` field is therefore descriptive metadata only. The current parser must never be described as signature verification, and a successful parse must never make a package installable. Keep the execution/install gates closed until a real verifier and installer have been integrated and tested.

## Trust roles and key separation

Adopt TUF's role separation rather than one long-lived key that signs everything:

| Trust role | Responsibility | Key-handling direction |
|---|---|---|
| Root | Defines trusted role keys, thresholds, and root rotation | Offline, tightly controlled, multi-person recovery |
| Targets | Authorizes named package/runtime targets and their lengths/digests | Separate from root; narrowly scoped delegated roles where useful |
| Snapshot | Binds a consistent set of targets metadata versions/hashes | Offline or tightly protected; not the frequently used online timestamp key |
| Timestamp | Freshness of snapshot metadata | Online and short-lived; compromise must not authorize arbitrary targets without the other role checks |
| Provenance signer | Attests to build outputs | Identity-bound signing with a trusted builder policy; separate from update repository authority |

Use distinct trust policies for stable, beta, and development channels. Do not let a development key authorize stable releases. Runtime vendors' own signatures may be recorded as additional evidence, but they do not replace NexaOS's policy decision or target authorization.

Root rotation must follow the TUF root-update procedure and threshold rules. Recovery from compromised keys must be documented before production. Never silently accept a new root because it was downloaded from the same mirror as an update.

## Required verification sequence

The future updater should implement a well-reviewed TUF client/library and follow its exact versioned specification. Do not hand-roll TUF JSON canonicalization, threshold counting, root rotation, delegation traversal, or metadata verification.

1. **Bootstrap trust:** ship an authenticated initial root metadata file in the OS image or another independently trusted installation channel. Record the root version and trusted metadata state durably.
2. **Update root:** process sequential root rotations with the required old-root and new-root threshold checks. Bound metadata sizes and the number of rotations processed in one update attempt.
3. **Timestamp:** verify threshold signatures, monotonically increasing version, and expiration against one fixed update-start time. Persist accepted metadata atomically.
4. **Snapshot:** verify the timestamp-authorized hash/length/version, threshold signatures, freshness, and rollback constraints.
5. **Targets/delegations:** verify snapshot-authorized metadata, role thresholds, expiration, delegation path and bounds. Restrict delegations to explicit target namespaces so a runtime publisher cannot authorize OS base packages.
6. **Target selection:** require an exact product, channel, architecture, component ID, version, and target path match. Reject ambiguous or duplicate target identities.
7. **Download:** enforce the signed maximum length while streaming; abort immediately on excess bytes, timeout, or storage quota exhaustion. Never buffer an unbounded target in memory.
8. **Payload digest:** compute the signed digest over the exact bytes and compare in constant time where applicable. Store the verified object under a content-addressed immutable staging name.
9. **Provenance:** if provenance is required by policy, verify its envelope, expected signer identity/issuer, trusted builder identity, predicate type, subject digest, canonical source repository, build type, and allowed external parameters. Reject unknown security-relevant external parameters.
10. **SBOM and policy:** validate the expected SBOM format and bind it to the same artifact digest; check license and redistribution decisions. SBOM presence is not a license approval.
11. **Install staging:** extract only from the already verified object, using a trusted destination directory descriptor and descriptor-relative no-follow operations. Enforce member count, per-file and total expanded size, compression ratio, path depth, and wall-clock limits. Never preserve untrusted ownership, device nodes, setuid/setgid bits, or archive-provided permissions.
12. **Publish:** write into a private staging tree on the same filesystem, fsync required files/directories, re-check policy, and atomically switch the active version only after complete success. Preserve the last known-good version for rollback.
13. **Record state:** persist accepted TUF metadata versions, product security epoch, installed artifact digests, provenance verification result, and transaction outcome using crash-safe atomic state updates.

Any failed verification, expired metadata, unavailable required verifier, unsupported critical algorithm, missing trust root, or state-write failure must stop installation. Network failure may defer an update; it must not weaken verification. Do not provide an unsigned or "best effort" install mode.

## Rollback and recovery policy

- TUF metadata versions and expirations must be checked against durable previously trusted state, not only values supplied by the current download.
- NexaOS's product security epoch should be monotonic and stored in protected system state. A manifest field alone cannot enforce anti-rollback.
- A normal application rollback to a previous known-good runtime may be allowed only when the package remains trusted and the rollback does not cross a revoked security epoch or known-vulnerable policy floor.
- OS security rollback must require an explicit recovery policy, authenticated recovery media, and a documented decision about data compatibility. Do not automatically reinstall a vulnerable build merely because the newest update failed.
- If trusted time is unavailable or the system clock is implausible, do not silently ignore TUF expiration. Define a safe clock-recovery policy before implementation.
- If persistent metadata state is lost or corrupted, return to a separately authenticated recovery/bootstrap process; do not trust arbitrary mirror metadata as a replacement.

## Provenance expectations for NexaOS runtime components

For each Wine/Proton/DXVK/VKD3D-Proton or other executable component, maintain a reviewed policy record with:
- exact upstream repository and immutable source revision;
- exact submodule/nested dependency revisions;
- canonical builder identity and permitted signing identity/issuer;
- expected build type and allowed external parameters;
- artifact subject digest and byte length;
- provenance reference and verification result;
- SBOM reference bound to the artifact digest;
- patches and patch provenance;
- license expression, notices, source obligations, and a human-reviewed redistribution decision;
- supported architecture, ABI, graphics requirements, and compatibility evidence;
- security status, revocation state, and minimum permitted security epoch.

A source tag or release name is not an immutable source identity. A repository URL is not proof that the artifact was built from that repository. A valid signature from an unexpected identity is a rejection, not a warning.

## Threat-to-control mapping

| Threat | Required control | Failure behavior |
|---|---|---|
| Compromised mirror or network | TUF metadata signatures, target digest/length, consistent snapshot | Reject metadata or payload |
| Stale metadata / freeze | Expiration checked against fixed update time | Defer update and report stale metadata |
| Rollback | Durable TUF version state and monotonic security epoch | Reject lower or revoked version |
| Mix-and-match | Snapshot binding of target metadata | Reject inconsistent metadata |
| Single online key compromise | Role separation, threshold root/targets/snapshot policy, key rotation | Limit authority; revoke/rotate via trusted root procedure |
| Malicious or substituted build | Provenance subject digest and expected builder/source/parameters | Reject provenance |
| Wrong signer identity | Explicit signer and issuer allowlist | Reject even if signature math succeeds |
| Archive traversal/race | Path registry plus descriptor-relative extraction under trusted directory FD | Abort extraction |
| Disk/memory exhaustion | Signed byte length plus streaming and expanded-size/member/time quotas | Abort and clean staging |
| Power loss during update | Atomic metadata/state persistence and staged publication | Recover old active version |
| License/redistribution violation | Independent per-component legal review and notice checks | Exclude component from package |

## Resource and compatibility considerations

- Perform network and provenance checks during download/install/update, not every application launch. Cache verification results only when they are bound to immutable content digests and a revocation/security-epoch policy.
- Hash payloads as they stream to disk to avoid a second full read where practical; still re-verify stored content when storage integrity is uncertain.
- Keep verified runtimes immutable and shared read-only where ABI and licensing boundaries permit. Keep writable prefixes, caches, and user data per application.
- Keep signature/provenance verification outside the latency-sensitive launch path. At launch, check the installed immutable manifest/digest state and policy version; do not contact the network.
- Bound metadata, delegation depth/count, package count, archive entries, download time, and expanded data to prevent denial of service.
- Measure update CPU, memory, disk I/O, and time on the low-end hardware baseline. Security checks should be incremental and stream-based, not implemented by loading whole multi-gigabyte runtime archives into memory.

## Implementation gates

Do not implement a custom cryptographic protocol in NexaOS. Before selecting a Rust library:
- inspect current Cargo workspace MSRV, lockfile, target triples, and license policy;
- evaluate maintained TUF client implementations and their support for the current TUF specification;
- verify canonical JSON and threshold/root-rotation behavior against upstream test vectors;
- evaluate Sigstore/in-toto verification support and offline bundle behavior separately;
- pin dependencies and review transitive dependency/license/security status;
- add independent negative tests for rollback, freeze, duplicate key IDs, wrong signer, wrong builder, wrong source repository, wrong subject digest, expired certificates, revoked roots, oversized metadata, and interrupted state persistence.

Do not introduce a dependency or claim cryptographic support until the dependency is selected, locked, integrated, and tested. The current workspace has only serde/serde_json and no cryptographic or TUF client dependency.

## Research sources

- TUF specification: https://theupdateframework.github.io/specification/latest/
- TUF roles and metadata: https://theupdateframework.io/docs/metadata/
- TUF security model and attack taxonomy: https://theupdateframework.io/docs/security/
- SLSA v1.2 provenance: https://slsa.dev/spec/v1.2/build-provenance
- SLSA v1.2 artifact verification: https://slsa.dev/spec/v1.2/verifying-artifacts
- SLSA v1.2 build-platform assessment: https://slsa.dev/spec/v1.2/assessing-build-platforms
- Sigstore signing model: https://docs.sigstore.dev/cosign/signing/overview/
- Sigstore security model: https://docs.sigstore.dev/about/security/
- Sigstore blob verification: https://docs.sigstore.dev/cosign/verifying/verify/

## Current NexaOS boundary

This document is a research-backed design decision only. No TUF client, cryptographic verifier, Sigstore verifier, provenance verifier, payload hashing pipeline, trusted persistent anti-rollback state, safe extractor, downloader, or installer is implemented by this change. The existing release-manifest signature envelope remains non-verified metadata. The execution and installation gates must remain closed.
