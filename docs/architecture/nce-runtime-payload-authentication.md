# NCE runtime payload authentication and installation contract

## Status

**No cryptographic verifier or trusted runtime installer is implemented.** The compatibility planner can select metadata records and expose expected SHA-256 strings, but those strings are not verified against runtime bytes. A manifest's `redistribution=approved` field is metadata, not legal evidence or cryptographic trust. No Wine or Proton payload is currently authenticated or launched by this system.

This contract defines the trust boundary for bundled runtime components. It does not authorize downloading or executing a runtime.

## Trust chain

A runtime payload is trusted only when all of the following links succeed:

1. A release manifest is parsed within strict bounds and its exact signed representation is verified using a pinned NexaOS public trust anchor.
2. The signing key is valid for the requested product, channel, architecture, release sequence and security epoch; it is not revoked and its key-usage policy permits runtime releases.
3. The signed manifest binds the exact component ID, version, architecture, byte length, SHA-256 digest, source revision, patch inventory, build provenance, SBOM and notice bundle.
4. The payload is copied into a bounded staging area and its observed byte length and SHA-256 digest match the authenticated manifest exactly.
5. The payload format is validated without executing scripts or following archive links; extraction is descriptor-relative, bounded and resistant to symlink, hard-link, traversal, special-file and mount-crossing attacks.
6. The installed component is placed in a root-owned, non-writable-by-applications location. Its identity and digest are recorded in trusted installation state.
7. The launch supervisor re-verifies the installed file identity and required digests immediately before use, or relies on an equally strong immutable-image guarantee established and documented by the platform.
8. The process launcher opens the exact verified runtime entry point without a path substitution window and executes it without a shell.

A failure at any step rejects the component. There is no fallback to an unverified system Wine/Proton binary, a PATH lookup, a user-writable runtime directory, or a post-install network download.

## Signature format and canonicalization

The implementation must choose one reviewed, maintained cryptographic library and a precise signed-message format before code is accepted. The current metadata parser's JSON struct is not itself a canonical signed representation: JSON whitespace, key ordering, escaping and duplicate-field behavior can produce ambiguity if implementations sign arbitrary serialized text.

The format must therefore define either:
- a deterministic canonical encoding with strict duplicate-key rejection and a documented canonicalization test suite; or
- a detached signature over a separately specified exact byte sequence whose digest and framing are unambiguous.

The signed statement must domain-separate NexaOS release metadata from other uses of the same key. It must include the schema version and intended product/channel so a valid signature cannot be replayed across products or channels. Reject unsupported algorithms, key IDs, signature encodings, lengths and critical extensions. Never permit an algorithm downgrade selected by untrusted input.

Trust anchors are public keys shipped through a separately authenticated OS trust-root process. Private signing keys never belong in this repository, client image, build artifacts, application process or ordinary CI secrets. Development keys must not authorize stable releases.

## Payload digest and byte handling

- Hash the exact bytes that will be installed, not a filename, URL, archive listing or decompressed approximation.
- Enforce the authenticated byte length while streaming; abort before exceeding it and reject early EOF or trailing bytes where the container format requires exact framing.
- Compute the digest while writing to a newly created staging file, then flush and close it before installation.
- Reopen the staged object through a trusted directory descriptor and verify its file type, ownership, mode, size and digest again before promotion.
- Reject symlinks, hard links where prohibited, device nodes, sockets, FIFOs, absolute paths, parent traversal, duplicate normalized paths and archive entries that collide after filesystem normalization.
- Bound total expanded size, individual file size, entry count, path length, nesting depth, compression ratio, CPU time and temporary storage.
- Do not invoke package hooks, shell scripts, dynamic loaders, or component code during validation.

## Installed runtime immutability

Runtime files must be owned by the system installer and not writable by the application identity, the broker's untrusted clients, or ordinary user sessions. The runtime tree must be mounted or otherwise enforced read-only for application execution. Per-app writable state belongs in a separate private directory.

The installer must not trust a path string supplied by the app. It resolves a component from a trusted installation database and opens it relative to a pinned root directory descriptor. The launcher must avoid a verify-then-open race by executing the same opened object where the platform supports it, or by using a reviewed immutable filesystem and descriptor-based strategy that prevents replacement between verification and execution.

A successful verification result is bound to:
- component ID and exact version;
- architecture and ABI expectations;
- payload digest and byte length;
- installed file identity;
- release sequence and security epoch;
- trust-root/key identity;
- installation root identity and policy epoch.

Any change to those bindings invalidates the result. A cached "verified" boolean without binding to the exact installed object is insufficient.

## Revocation, rollback and recovery

Runtime components share the OS update trust system. A component cannot self-update, lower its own security epoch, add a new trust key, or bypass release policy. The updater rejects revoked keys, revoked component versions and releases below the trusted anti-rollback floor. Key rotation and emergency revocation must be authenticated by the existing trust root or a separately reviewed recovery authority.

If verification fails after an update, retain the previous known-good system/runtime slot and restore it through the authenticated recovery transaction. Never repair a corrupt runtime by silently fetching a different binary or falling back to a host-installed runtime. Preserve user data during recovery.

## Licensing and provenance are independent gates

Cryptographic authenticity does not establish redistribution rights, and an SPDX identifier does not establish legal approval. Each Wine, Proton, DXVK, VKD3D-Proton, Vulkan, audio, input, font, codec or Microsoft component requires its own version-specific review, notices, source and patch inventory, provenance and SBOM. A signed release may attest that the project approved a component, but the underlying review evidence must remain auditable.

## Required adversarial acceptance

- Invalid signature, unknown key, revoked key, wrong channel, wrong architecture and algorithm downgrade.
- JSON duplicate keys, canonicalization mismatch, signature truncation and cross-product signature replay.
- Payload substitution, truncation, appended bytes, digest mismatch, size overflow and archive bomb.
- Symlink/hard-link races, duplicate normalized paths, special files, mount escapes and staging-directory replacement.
- Replacement of the runtime after verification but before process creation.
- User-writable PATH entries, host runtime fallback and runtime search-path hijacking.
- Key rotation, emergency revocation, offline recovery and anti-rollback after power loss.
- App identity attempts to modify installed runtime files or trusted verification state.

## Exit criteria

Runtime authentication remains open until signature verification, trust-anchor lifecycle, payload hashing, safe staging/extraction, immutable installation, anti-rollback, revocation and descriptor-safe launch binding are implemented and independently reviewed. Metadata parsing, unit tests over fake digests, and a successful Wine/Proton version lookup do not close this gate.
