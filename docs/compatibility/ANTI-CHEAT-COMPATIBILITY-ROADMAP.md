# NexaOS anti-cheat game compatibility roadmap

**Status:** target and architecture definition only. This document does not claim
that anti-cheat-protected games are currently enabled or validated in NexaOS.

## Target

NexaOS aims to run Windows games whose anti-cheat vendor and game publisher
explicitly support Linux/Wine/Proton, including all titles in that approved
category that can be validated on NexaOS's supported hardware. The target is
not limited to a single anti-cheat product or a small set of demonstration
games.

A game's compatibility is title-specific. The presence of Easy Anti-Cheat,
BattlEye, VAC, or another anti-cheat name alone does not prove the game's
publisher has enabled Linux support. Valve documents Proton support for
Easy Anti-Cheat and BattlEye, but both require game-side configuration:
- Easy Anti-Cheat requires the developer to enable Linux support for the
  relevant build and ship the matching Linux client module.
- BattlEye requires a manual per-title configuration coordinated with Valve
  or BattlEye.
- Valve says kernel-space anti-cheat solutions are not currently supported by
  Proton.

For a title whose publisher has enabled a supported user-mode Linux module,
NexaCompat now prefers the verified UMU/Proton adapter over plain Wine. If only
plain Wine is available, the planner refuses to call the anti-cheat path ready.
This is a conservative runtime choice, not a promise that the individual title
will pass its vendor checks. The official Proton integration still requires
the game's publisher to enable the EAC Linux module or complete the per-title
BattlEye configuration.

Sources:
- Valve Steamworks, [Steam Hardware and Proton](https://partner.steamgames.com/doc/steamhardware/proton)
- Epic, [Awesome Gaming on Linux Without Cheating](https://onlineservices.epicgames.com/news/introducing-easy-anti-cheat-linux-v2)

## Important new target: Easy Anti-Cheat Linux v2

Epic announced Easy Anti-Cheat Linux v2 on October 14, 2026 and updated the
announcement on December 2, 2026 when the Fortnite Linux beta became available
through Proton. At the time of this document, Epic describes Fortnite as the
initial live pilot and says it plans to make EAC Linux v2 available to other
developers after validating it.

This is a different compatibility path from legacy EAC's existing per-game
Linux module. NexaOS must not assume that every older EAC-enabled game can use
EAC Linux v2, or that every game using EAC has opted into either mode.

Epic's currently documented EAC Linux v2 requirements include:
1. A kernel signed by a key Epic recognizes, with separately maintained
   out-of-tree kernel modules signed to the same accepted standard.
2. TPM 2.0 present and enabled in firmware.
3. UEFI Secure Boot enabled with an accepted key chain.
4. Measured boot records produced by the boot manager.
5. IOMMU enabled for non-handheld devices, with passthrough disabled.
6. Kernel Lockdown in integrity mode.
7. Kexec explicitly disabled for the protected boot profile.
8. BPF LSM loaded and active.

Epic explicitly lists the Debian Secure Boot CA among the currently recognized
keys. Epic also documents a vendor-provided systemd service that is started
only while an EAC Linux v2-protected game is running and stopped when it exits.
EAC Linux v2 does not install an anti-cheat kernel module; it uses existing
Linux security features, eBPF logic, and that service.

Epic says a separate boot entry may be maintained for protected games, allowing
a normal desktop profile and a stricter anti-cheat gaming profile. NexaOS should
follow that model rather than silently changing the user's normal boot
configuration. The current NexaOS live preview does not yet implement this
profile or EAC Linux v2.

Sources:
- Epic, [EAC Linux v2 brings Fortnite to Linux in beta](https://onlineservices.epicgames.com/news/eac-linux-v2-brings-fortnite-to-linux-in-beta)
- Epic, [EAC Linux v2 requirements](https://onlineservices.epicgames.com/news/introducing-easy-anti-cheat-linux-v2)

## Game catalogue and status rules

The community-maintained
[Are We Anti-Cheat Yet? project](https://github.com/AreWeAntiCheatYet/AreWeAntiCheatYet)
maintains its catalogue in
[games.json](https://github.com/AreWeAntiCheatYet/AreWeAntiCheatYet/blob/master/games.json).
NexaOS now includes an offline snapshot from upstream commit
[`4e999a073a4da561b3aebfc68259fc08ed39ae08`](https://github.com/AreWeAntiCheatYet/AreWeAntiCheatYet/commit/4e999a073a4da561b3aebfc68259fc08ed39ae08),
retrieved December 6, 2026. That snapshot contains 1,167 games: 196 Supported,
281 Running, 636 Broken, 52 Denied, and 2 Planned. The upstream dataset is MIT
licensed; its original license is shipped with the snapshot. NexaOS's manual
refresh tool is `scripts/update-anti-cheat-catalogue.py --refresh`. Snapshot
counts and statuses change when the community updates its records.

The tracker is a discovery and regression signal, not a publisher contract or
a NexaOS test result. NexaOS must keep the source status separate from its own
validation status. In particular, a community "Running" result must not be
reported as vendor-approved support without additional evidence.

Every catalogue entry should record:
- Game name, store/product ID, publisher, and supported architecture.
- Anti-cheat vendor and exact product/mode (for example legacy EAC, EAC Linux
  v2, or BattlEye), not just a generic anti-cheat label.
- Upstream tracker status, source URL, last update date, and the publisher or
  vendor evidence for Linux/Proton enablement.
- Proton version, Steam runtime, launcher/store path, game build, and relevant
  launch options.
- NexaOS release, kernel build/version, GPU, driver, Vulkan capability, and
  whether the normal or anti-cheat gaming boot profile was used.
- Test date and separate results for anti-cheat initialization, authentication,
  matchmaking/session entry, gameplay stability, and clean exit.

Use these user-facing classifications:
- **Publisher-enabled:** the publisher has enabled the vendor's documented
  Linux/Proton path. NexaOS still needs its own test before claiming a pass.
- **Conditionally enabled:** publisher/vendor support exists, but the title
  requires a specific boot profile, hardware capability, launcher, or driver.
- **Community-running:** reports indicate that it runs, but publisher/vendor
  approval or the exact supported configuration has not been confirmed.
- **Blocked/denied:** the publisher or vendor blocks the Linux/Proton path, or
  the protection depends on a currently unsupported kernel-space component.
- **Untested:** there is not enough current evidence.

Never collapse the upstream status and the NexaOS result into one badge. A
supported game can still fail on a particular GPU/driver or after an upstream
game update.

## Required execution principles

1. Use official Steam and publisher launchers and the upstream Proton build
   selected for that title. Do not replace anti-cheat libraries with
   unofficial copies.
2. Preserve anti-cheat initialization and integrity checks. Do not disable,
   patch, rename, spoof, intercept, or bypass anti-cheat components, telemetry,
   attestation, or server validation.
3. Use the publisher's enabled Linux/Proton mode. If a title does not have one,
   classify it as blocked or unverified rather than trying to force it to run.
4. Keep the normal desktop boot profile separate from any profile that needs
   additional measured-boot, Secure Boot, TPM, IOMMU, lockdown, kexec, or BPF
   LSM requirements.
5. Preflight the device and report which requirements are or are not met.
   Do not silently change firmware settings, enroll keys, replace a kernel, or
   alter the user's boot configuration.
6. Do not store game account credentials, launcher tokens, session cookies, or
   personal game data in the repository or GitHub Actions.
7. Treat a game update, anti-cheat update, Proton update, kernel update, or
   graphics-driver update as a potential compatibility regression requiring
   retesting.

## Test architecture

### CI and virtualized tests

CI can validate the NexaOS-owned compatibility fixtures, Wine/Proton package
selection, manifest parsing, game-catalogue validation, and the read-only
anti-cheat environment preflight logic. It can also verify that the intended
vendor runtime and signed system service are present when those integrations
are implemented.

A CI pass must not claim a protected online game works. Headless virtual
machines do not reproduce all hardware-backed attestation, physical GPU,
firmware, or publisher matchmaking conditions.

### Physical-device game validation

Each publisher-enabled title must be launched using its official store build
and unmodified vendor anti-cheat components on a physical test device. Record
the title and game build, anti-cheat mode, Proton version, boot profile,
kernel, Secure Boot/TPM/IOMMU/lockdown/BPF state where relevant, GPU/driver,
anti-cheat startup outcome, online session outcome, gameplay smoke result,
and exit cleanup.

The first EAC Linux v2 validation target is the Fortnite Linux beta on hardware
that meets Epic's published requirements. Other legacy EAC and BattlEye titles
must be tested using the separate publisher-enabled configuration for each
game. Add other anti-cheat families only after their vendors document an
approved Linux/Proton path.

## Implementation order

1. Import and normalize the upstream title catalogue, preserving upstream
   statuses, evidence links, and update timestamps. Never auto-promote
   community-running titles to publisher-enabled.
2. Implement read-only anti-cheat capability discovery for firmware/boot/kernel
   requirements. Produce a clear pass/missing/unknown report without changing
   system settings.
3. Design the optional anti-cheat gaming boot entry and verify its signed boot
   chain, accepted key, measured boot, TPM, IOMMU, kernel lockdown, kexec, and
   BPF LSM properties. Keep the ordinary desktop profile unchanged.
4. Integrate vendor-supplied EAC Linux v2 service/runtime according to Epic's
   official distribution-maintainer instructions. Do not create a replacement
   service or bundle unofficial anti-cheat files.
5. Validate Fortnite EAC Linux v2 on qualifying physical hardware, then build
   separate legacy EAC and BattlEye regression profiles from publisher-enabled
   titles.
6. Expand the title matrix across GPU/driver and Proton versions, and publish
   only the exact combinations that pass.

## Current boundary

The current preview includes Wine/Steam/Proton packages and repeatable
project-owned Wine API and real-application smoke tests. The planner now prefers
Proton for title profiles marked as publisher-enabled user-mode anti-cheat and
refuses to certify a Wine-only path for those profiles. This does not itself
enable a title's anti-cheat module or prove online play. NexaOS still does not
have Epic-recognized distribution-key confirmation, the vendor-supplied EAC
Linux v2 service integration, a dedicated anti-cheat gaming boot entry, or
physical protected-game test evidence. Those require vendor cooperation and
hardware testing before a protected title can be declared supported.
