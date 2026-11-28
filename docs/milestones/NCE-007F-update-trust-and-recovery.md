# NCE-007F: Authenticated updates, rollback protection, and recovery

## Status and authority

**Design contract only. No updater, signing-key infrastructure, secure-boot integration, rollback counter, or recovery environment is implemented by this document.** NCE-007F is a mandatory release-security design gate. It does not authorize unattended privileged installation or runtime-component downloads.

## Security goals

- Accept only update metadata authenticated by an explicitly trusted NexaOS release key.
- Bind every payload to the authenticated manifest by cryptographic digest, size, component identity, version, architecture, and release channel.
- Prevent network mirrors, caches, and transport intermediaries from substituting packages.
- Prevent downgrade to a release below the device's accepted security floor.
- Preserve a bootable, known-good system if an update is interrupted, corrupt, or fails health checks.
- Keep runtime-component updates under the same trust policy as OS updates; no compatibility backend may self-update from an application process.
- Make recovery understandable and preserve user data by default.

## Trust model

### Release metadata

TUF repository metadata (root, targets, snapshot, timestamp, and any constrained delegated targets roles) authorizes the release target and binds its exact length and digest. The release-manifest payload must bind:
- schema version and release sequence;
- product, channel, architecture, and supported installation layout;
- minimum updater version and minimum accepted security epoch;
- exact package/component identities, versions, sizes, and SHA-256 digests;
- dependency relationships and install ordering;
- source revision, build provenance reference, and SBOM reference;
- required migration steps and recovery compatibility;
- signing-key identity and validity metadata.

The parser must be bounded, reject unknown critical fields, reject duplicate identities, and fail closed on unsupported schema versions. Metadata authenticity must be verified before any payload is trusted. A hash supplied by the same unauthenticated transport as a payload is not an authenticity check.

### Key lifecycle

- Keep release-signing private keys offline or in an appropriately protected signing service; never embed private keys in the OS image, repository, CI logs, or update client.
- Separate development, staging, and production trust roots and release channels.
- Require a documented multi-person approval process for production key use.
- Define key rotation with an overlap period and a signed transition statement authorized by the currently trusted root and the new root.
- Define emergency revocation and recovery if a key is compromised.
- The client ships only public trust anchors and policy; trust-anchor updates require the TUF root-rotation procedure. The release-manifest payload is not a substitute for root/targets/snapshot/timestamp metadata.
- Record signing algorithm, key ID, signature format, and cryptographic library version. Select maintained implementations after a focused security review.

### Anti-rollback

- Enforce a monotonically increasing release sequence or security epoch in trusted device state.
- Reject older metadata even when its signature is valid, except through a separately designed, authenticated recovery procedure.
- Do not use wall-clock time as the only anti-rollback mechanism.
- Protect accepted-version state from ordinary application writes. Document behavior on devices without hardware-backed monotonic storage and the residual risk if local administrator/root compromise is in scope.
- Downgrade must never silently restore a vulnerable kernel, runtime, policy, or trust root.

## Payload verification and installation

1. Fetch metadata from any configured mirror; mirrors are untrusted transports.
2. Parse under strict size/count limits.
3. Verify the release signature and trust chain.
4. Check product/channel/architecture, release sequence, security epoch, and updater compatibility.
5. Resolve the complete dependency graph without arbitrary script execution.
6. Fetch payloads into a bounded staging area.
7. Verify exact byte length and cryptographic digest for every payload; verify package signatures where the package format provides an independent signature.
8. Verify provenance/SBOM references and enforce the release's component allowlist.
9. Stage into an inactive system slot or an equivalently recoverable transaction. Never overwrite the currently booted critical system in place without a proven rollback mechanism.
10. Flush required data, atomically switch the boot selection, and retain the previous known-good slot until health acceptance.
11. Run a bounded post-boot health check. If it fails or times out, restore the previous slot automatically without deleting user data.
12. Record a minimal local update result without secrets or full filesystem paths.

Installation scripts must not receive arbitrary shell strings from metadata. Prefer declarative package operations and fixed, reviewed helpers. Any unavoidable maintainer script runs under a documented constrained environment and must not be able to rewrite trust roots or disable security enforcement.

## Interrupted updates and low-storage behavior

- Reserve and verify sufficient space before staging; do not begin a transaction that cannot complete safely.
- Preserve the active system and user data on power loss, reboot, disk-full, mirror failure, hash mismatch, signature failure, or package extraction failure.
- Use checksummed transaction state and idempotent recovery.
- Clean abandoned staging data only after confirming it is not referenced by the active or fallback boot entry.
- Never delete user files to make an update fit. Ask the user to free space or defer the update.
- Make update progress, required space, restart requirements, and rollback outcomes visible.

## Runtime component policy

Wine, Proton, DXVK, VKD3D-Proton, fonts, codecs, and other compatibility components are ordinary signed system components under this release process. The app process cannot install or update them. Every component requires exact source revision, patch inventory, redistribution review, build provenance, SBOM entry, payload digest, and release-manifest binding. A component manifest marked "approved" is not a substitute for signed release metadata or payload verification.

## Recovery

- Keep a documented recovery boot path that can verify and restore a known-good signed system image.
- Recovery must not trust metadata or scripts from the failed installation.
- Recovery tools must distinguish repairable system state from user data and require explicit confirmation before destructive data operations.
- Preserve user home data by default; explain any action that could affect it.
- Document offline recovery, missing-network recovery, low-disk recovery, interrupted key rotation, and compromised signing-key response.
- Publish supported recovery media and test it independently of the primary boot environment.

## Implemented planning primitives (not updater acceptance)

The NCE crate now contains a strict release-manifest metadata parser, a pure transaction state machine, and an archive-member path/type validator. They provide input and transition contracts only. They do not authenticate signatures, hash payloads, persist journal state, write inactive slots, extract packages, change boot entries, or perform rollback.

## Required adversarial acceptance

- Invalid, missing, expired, revoked, and wrong-channel signatures are rejected.
- Payload substitution, truncation, appended data, digest mismatch, and wrong architecture are rejected.
- Duplicate package identities, dependency cycles, path traversal in archive members, and unsafe install paths are rejected.
- Old but correctly signed releases are rejected below the accepted security epoch.
- Power loss and forced reboot at every transaction boundary leave either the old or new complete system bootable.
- Low disk, corrupted staging metadata, unavailable mirrors, and partial downloads do not alter the active system.
- Key rotation and emergency revocation are exercised with a recovery path.
- An application running inside NCE cannot write update state, replace trusted keys, install components, or request an arbitrary privileged package operation.

## Release gate

NCE-007F remains open until an implementation, independent key-management review, interrupted-update tests, rollback tests, offline recovery exercise, and supported-device trust-chain statement are accepted. No production update or installer claim is permitted before then.


## Supply-chain architecture reference

Use [NCE runtime and update supply-chain trust architecture](../architecture/nce-runtime-supply-chain-trust.md) as the integration decision for TUF repository metadata, SLSA provenance verification, Sigstore identity/transparency, payload binding, and trust-role separation.
