# Runtime component manifest

## Why this exists

NexaOS intends to ship a built-in Windows compatibility stack so users do not
need to locate and configure Wine, Proton, graphics translation layers, or
supporting components after installation. That goal requires a precise,
auditable inventory of every runtime payload.

This manifest is a packaging control, not a downloader, installer, license
opinion, cryptographic signature verifier, or compatibility claim.

## Required component evidence

Each component record identifies:

- Stable component ID, exact version, kind, and CPU architecture.
- HTTPS upstream location and immutable source revision.
- SHA-256 digest of the exact built payload.
- SPDX license identifier/expression.
- Explicit redistribution decision and a reference to the review supporting
  an approved decision.
- Confirmation that required notices are included.
- Build-provenance reference and references to any NexaOS patches.

The parser rejects unbounded input, unknown fields, duplicate component
identities, malformed digests/revisions, and non-HTTPS source locations.
Unknown schema versions fail closed.

## Packaging policy

Review-required and prohibited components are never returned as packaging
candidates. Approved records must include a license-review reference and
notice confirmation. The Rust validator checks metadata consistency only; it
does not decide whether a license permits redistribution.

Before shipping a component, the release process must independently verify:

1. The review reference resolves to an approved, component- and version-specific
   legal/redistribution decision.
2. The exact upstream source revision and any patch set are available.
3. The build recipe, toolchain, and provenance are recorded.
4. The payload SHA-256 matches the bytes being packaged.
5. Required copyright, license, source-offer, attribution, trademark, and other
   notices are included as applicable.
6. The manifest and payload metadata are authenticated by the NexaOS update
   signing system and protected against rollback.

A boolean or string in an untrusted manifest is not proof of legal approval.
The signed-update verifier must authenticate the manifest before any
packaging or installation consumer trusts it.

## Initial component candidates

Wine is the primary user-mode compatibility foundation to evaluate. Proton,
DXVK, VKD3D-Proton, the Vulkan loader, and audio/input integration are separate
components; they must not be treated as one license or one redistribution
decision. Microsoft runtime packages require separate product-specific
redistribution review. No component is approved merely because its source is
publicly available.

The initial manifest intentionally contains no approved binary payloads. Exact
versions, source revisions, license expressions, and redistribution decisions
must be researched and reviewed before records are added. This avoids
accidentally presenting a candidate as legally shippable.
