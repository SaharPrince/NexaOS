# Compatibility component and graphics review

## Architecture decision

NCE owns the user experience, compatibility policy, per-application state,
runtime selection, packaging inventory, and evidence catalogue. It should
integrate mature user-mode compatibility projects rather than reimplement
Win32/NT APIs or graphics translation from scratch.

Initial direction for evaluation:

- Wine is the general-purpose Windows user-mode compatibility foundation.
- Proton-derived components are a distinct gaming profile, not a synonym for
  Wine and not a universal replacement for the desktop profile.
- DXVK and VKD3D-Proton are optional graphics translation components selected
  only when the GPU and driver satisfy their requirements.
- Keep a reviewed fallback path for older GPUs and systems without the needed
  Vulkan support. Do not silently replace a user's graphics driver.
- Vendor GPU drivers remain distro-managed components unless a separate
  redistribution and update review approves a specific payload.

## Licensing and redistribution controls

Public source availability is not redistribution approval. Every exact source
revision, submodule, patch, binary asset, and bundled runtime must receive its
own inventory and review.

Known upstream licensing signals to verify against the exact pinned revisions:

| Component | Upstream licensing signal | Packaging rule |
| --- | --- | --- |
| Wine | Wine source identifies LGPL-2.1-or-later | Preserve notices and satisfy source/offer obligations for the shipped revision |
| Proton | Distribution includes multiple components and licenses | Never infer all subcomponent terms from the top-level repository license |
| DXVK | Upstream identifies zlib/libpng license | Verify exact revision, notices, and build outputs |
| VKD3D-Proton | Upstream identifies LGPL-2.1-or-later | Verify exact revision, notices, and source obligations |
| Vulkan loader/drivers | Loader and vendor drivers are separate projects | Prefer distro packages; review each vendor payload independently |
| Microsoft runtimes | Product-specific redistribution terms | Do not bundle without explicit product-specific approval |

Primary upstream references:

- https://github.com/ValveSoftware/wine
- https://github.com/ValveSoftware/Proton
- https://github.com/ValveSoftware/Proton/blob/proton_11.0/dist.LICENSE
- https://github.com/doitsujin/dxvk
- https://github.com/doitsujin/dxvk/blob/master/LICENSE
- https://github.com/HansKristian-Work/vkd3d-proton
- https://github.com/HansKristian-Work/vkd3d-proton/blob/master/COPYING

These references are research starting points, not legal approval. Recheck the
license files at the exact source commit selected for packaging. Proton's
distribution license inventory is especially important because the package
contains components with different licensing terms.

## Graphics compatibility and low-end hardware

DXVK/VKD3D-Proton compatibility depends on more than the Windows API version.
Record at least:

- GPU vendor, device, and supported feature level.
- Vulkan API version and relevant extensions.
- Exact kernel and userspace driver versions.
- DXVK/VKD3D-Proton version and selected backend.
- Wine/Proton runtime revision and patch set.
- Application version, architecture, and reproducible test scenario.

A newer graphics translation stack can exclude older GPUs. The OS therefore
needs a fallback path, explicit unsupported reasons, and low-end testing rather
than assuming the newest backend is always best.

Measure startup latency, steady-state memory, CPU overhead, frame pacing,
stability, and power use on the existing low-end hardware baseline. Do not
optimize the ISO size by removing required compatibility features; instead
ship reviewed components in the initial image and load expensive runtime
services only when an application needs them.

## Release gate

A component may enter a release image only when all of the following exist:

1. Exact upstream repository and immutable source revision.
2. Complete submodule and third-party source inventory.
3. Patch list and provenance for the built payload.
4. SHA-256 digest of the actual payload.
5. Per-component license expression and human-reviewed redistribution
   decision tied to that exact revision.
6. Required license texts, copyright notices, source offers, and attribution.
7. Authenticated manifest and update-signing/rollback protection.
8. Defined security support and update ownership.

The runtime manifest validator checks metadata shape only. It is not an SPDX
parser, signature verifier, binary hash verifier, source auditor, or legal
decision engine.

## Compatibility claims

Do not publish a supported-app claim from a successful launch alone. Evidence
must identify the exact app version, runtime, graphics backend, host kernel,
driver, test dimensions, and outcomes. Online multiplayer claims additionally
require explicit publisher/provider approval for the anti-cheat configuration.
NCE must never bypass, spoof, disable, or tamper with anti-cheat or DRM systems.
