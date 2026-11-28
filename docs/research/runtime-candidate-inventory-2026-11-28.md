# Windows compatibility runtime candidate inventory

**Research snapshot:** 2026-11-28  
**Status:** candidate selection only; not an approved binary manifest and not an execution authorization.

This inventory narrows the upstream components NexaOS should evaluate. It deliberately separates a human-readable release candidate from the immutable source revision, build provenance, payload digest, and legal evidence required by the runtime manifest.

## Recommended first integration split

| NexaOS profile | Candidate | Why this is the starting point | Current gate |
|---|---|---|---|
| Desktop applications | Wine 11.0 stable | Stable upstream Wine baseline for ordinary Windows user-mode applications; avoids treating a development snapshot as a stable default | Review exact source tag/commit, distro build dependencies, license notices, and app compatibility |
| Games | Valve Proton 11.0-3 | Current Valve Proton release candidate; use its coordinated runtime and support branches as one tested unit rather than mixing unrelated graphics-translation versions | Review complete subcomponent inventory, Steam-specific assumptions, licensing, and publisher-supported game/anti-cheat status |
| Optional D3D 9/10/11 component | DXVK 3.1.1 | Current upstream release candidate for Direct3D 9/10/11 over Vulkan | Do not overlay onto Proton until exact Proton support-branch relationship and driver requirements are confirmed |
| Optional D3D 12 component | VKD3D-Proton 3.1 | Current upstream release candidate for Direct3D 12 over Vulkan | Do not overlay onto Proton until exact Proton support-branch relationship and driver requirements are confirmed |

WineHQ currently identifies Wine 11.0 as stable and 11.23 as the development release (2026-11-28). NexaOS should use the stable branch as its initial general-desktop baseline; development releases can be evaluated separately and must not silently replace the stable baseline.

Proton 11.0-3 is a gaming-oriented release. It contains a coordinated set of components and compatibility changes. NexaOS should initially treat that runtime as an integrated unit. Independently swapping in the newest standalone DXVK or VKD3D-Proton build can create an untested combination and should require a separate compatibility record.

## Exact source identity is still mandatory

A release label is not a sufficient immutable pin. Before any binary can enter an image, the release candidate must be resolved to:

1. Full upstream repository URL and exact tag.
2. Full 40-character Git commit SHA (or a cryptographically verified source archive identity where upstream does not publish Git tags).
3. Complete submodule and nested-component revisions.
4. Exact build recipe, toolchain/container identity, patches, and build inputs.
5. Reproducible-build result or documented build provenance.
6. SPDX SBOM for the complete runtime, including separately licensed subcomponents.
7. Per-component license review, required notices, source-offer/source-publication obligations, and redistribution decision.
8. Signed NexaOS release manifest and verified SHA-256 digest for every installed payload.

No source commit SHA, payload digest, or legal clearance is inferred from a release name in this document. The runtime manifest must continue to mark these candidates as review-required until all evidence is attached. Never set `redistribution=approved` merely because a project is open source or its repository has a top-level license.

## Runtime composition rules

### Desktop application profile

- Keep a Wine-based profile separate from the Proton gaming profile.
- Use a per-application writable prefix; never share writable prefixes between unrelated applications.
- Keep Wine/runtime files immutable and read-only to launched applications.
- Select architecture and WoW64 behavior from inspected PE metadata and the exact runtime build's supported configuration.
- Do not bundle proprietary Microsoft redistributables, fonts, codecs, or other third-party files without checking the exact redistribution terms.

### Gaming profile

- Start with the complete Proton 11.0-3 component set and its own declared dependency revisions.
- Do not assume Steam-specific features or interfaces work outside Steam; isolate and document the pieces NexaOS actually needs.
- Keep per-game prefix and shader cache isolated by application identity.
- Treat publisher/anti-cheat support as a per-title, externally verified compatibility condition. Never bypass, spoof, patch, disable, or tamper with anti-cheat.
- A title not officially supported by its publisher and anti-cheat provider must not be advertised as supported.

### Graphics translation

- DXVK is a Direct3D 9/10/11-to-Vulkan translation layer, not a substitute for a compatible Vulkan driver.
- VKD3D-Proton translates Direct3D 12 to Vulkan and has substantially different feature and driver requirements from DXVK.
- Select these components only after checking GPU architecture, Vulkan loader, driver version, required extensions/features, and the runtime's own support branch.
- Keep a conservative fallback path for native Linux applications; do not make a missing Vulkan feature silently fall back to an unsafe or misleading compatibility claim.

## Dependency and resource strategy

- Prefer one immutable shared runtime payload per reviewed build, with per-app writable state kept separate.
- Avoid downloading or updating executable runtime components at application launch.
- Deduplicate read-only runtime files only where ABI, license, and update boundaries permit.
- Measure startup time, resident memory, CPU overhead, shader-cache growth, disk footprint, and graphics performance on both the low-end baseline and a modern system.
- Keep runtime components out of the base image until a user actually opts into the compatibility feature, unless image-size and licensing review justify a preinstalled base.
- Do not promise universal Windows app/game compatibility; publish a tested compatibility matrix by runtime version, architecture, GPU/driver, and title.

## Packaging decision checklist

A component is not eligible for packaging until every item below is complete:

- [ ] Exact full source revision and immutable upstream source reference recorded.
- [ ] All submodules and nested dependencies pinned.
- [ ] License and redistribution review completed for every component and bundled asset.
- [ ] Required notices and corresponding source materials included.
- [ ] SBOM generated and reviewed.
- [ ] Build provenance recorded; artifact digest independently verified.
- [ ] Signed manifest created and signature verification implemented in the installer.
- [ ] Safe extraction, path validation, immutable installation, and anti-rollback are implemented.
- [ ] Compatibility and adversarial sandbox tests pass on supported kernel/driver baselines.
- [ ] Rollback and uninstall behavior are verified.

## Upstream sources

- Wine stable/development status and release news: https://www.winehq.org/
- Wine 11.0 stable release announcement: https://list.winehq.org/hyperkitty/list/wine-releases%40list.winehq.org/message/UL6L2GJ55VYUJ5KUMBZ3TZSXRFJ52QG6/
- Wine 11.23 development release announcement (2026-11-27): https://www.winehq.org/news/2026112701
- Valve Proton releases: https://github.com/ValveSoftware/Proton/releases
- Valve Proton source and redistribution notes: https://github.com/ValveSoftware/Proton
- DXVK releases: https://github.com/doitsujin/dxvk/releases
- VKD3D-Proton releases: https://github.com/HansKristian-Work/vkd3d-proton/releases
- SPDX license list and expression guidance: https://spdx.org/licenses/

## Current NexaOS implementation boundary

This inventory does not add runtime binaries, download/install logic, signature verification, payload hashing, safe archive extraction, or executable launching. The existing runtime manifest validates metadata syntax and requires review evidence for approved entries, but it does not authenticate any manifest or payload. The execution gate must remain closed until those mechanisms and the Linux sandbox backend are implemented and tested.
