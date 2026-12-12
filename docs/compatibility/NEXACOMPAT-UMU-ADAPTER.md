# Internal Proton/UMU runtime adapters

## Product boundary

NexaCompat has one Windows-workload model for both applications and games. UMU
and Steam are optional internal runtime adapters, not separate NexaOS
launchers, game libraries, or user-managed profiles. Users interact with the
Windows Applications experience; NexaCompat owns runtime choice and setup.

## UMU adapter

The Python module `desktop/nexaos-welcome/nexaos_compat_launchers.py`
provides `UmuProtonAdapter` and the internal `UmuWorkloadProfile` data
structure.

- A workload can proceed only when the policy plan is `ready`, launch is
  explicitly permitted, and the chosen backend is `umu_proton`.
- The adapter starts a selected Windows `.exe` through the public
  `umu-run <FILE> [ARG...]` interface and passes each argument separately.
- Profile/workload identifiers are validated and passed to UMU's documented
  `GAMEID` environment key. `STORE` and `PROTONPATH` are optional internal
  profile metadata, not user-facing runtime selectors.
- An explicitly selected `PROTONPATH` must be a non-symlink runtime directory
  with an executable regular `proton` entry point and a regular
  `toolmanifest.vdf` or `compatibilitytool.vdf`. Both control files are
  bounded, checked for safe ownership/mode, and SHA-256 fingerprinted before
  launch. Incomplete or unsafe explicit runtimes are rejected before UMU starts.
- A private, atomic, mode-0600 JSON sidecar is written beside each workload
  prefix before process start. It records whether a pinned explicit runtime was
  selected and its control-file fingerprints. When `PROTONPATH` is omitted,
  the evidence explicitly says UMU's managed default was used and that this
  adapter did not capture/pin its exact build; it does not invent a version.
- Each workload gets a private prefix under
  `~/.local/share/nexaos/compat/prefixes/<profile-id>` when this standalone
  adapter is used. The primary Windows Applications runner instead uses its
  selected managed prefix for both Wine and UMU execution.
- Inherited environment variables are filtered to preserve the desktop
  session without forwarding loader and Python injection overrides.
- Tests use a stub executable and never start a real commercial application.

UMU documents `umu-run <FILE> [ARG...]`, and documents `WINEPREFIX`,
`GAMEID`, `PROTONPATH`, and `STORE` as optional environment settings:
https://github.com/Open-Wine-Components/umu-launcher/blob/main/docs/umu.1.scd

When `PROTONPATH` is omitted, UMU selects its managed UMU-Proton runtime.
UMU also manages the required Steam Linux Runtime and can download/update
those components automatically. This means the user does not have to install
or configure Proton or Steam Linux Runtime manually. NexaOS pins and verifies
the UMU launcher package (`python3-umu-launcher 1.4.4-1`), but the product
path currently delegates the managed Proton/Steam Linux Runtime lifecycle to
UMU rather than pinning those payloads to a NexaOS release.

The CI execution smoke is deliberately more deterministic: it stages
checksum-pinned UMU-Proton and Steam Linux Runtime builds, then verifies the
actual runtime paths and successful Windows process execution. Those pinned
CI fixtures are evidence for that test run; they are not a claim that the
product runtime is pinned to the same builds.

Before release, NexaOS still needs to resolve and capture the exact managed
default Proton and Steam Linux Runtime builds selected internally by UMU,
define an update/rollback and recovery policy, and test first-run provisioning
and runtime updates. Explicitly pinned Proton paths now carry a reproducible
fingerprint of the Proton entry point and tool manifest; that fingerprint is
not a full-tree payload integrity attestation. A
successful UMU launch alone does not establish compatibility on other
hardware or with other Proton/Steam Runtime builds.

## Steam-managed runtime handoff

`SteamProtonAdapter` is a narrow internal handoff to the official Steam
client for workloads whose account, license, or entitlement lifecycle is
owned by Steam. It validates the numeric App ID and sends the canonical
`steam://run/<AppID>` URI only after NexaCompat approves the
`steam_proton` backend. Steam retains responsibility for login, entitlements,
downloads, updates, and its own Proton lifecycle.

Steam's public Steamworks documentation describes the relaunch URI:
https://partner.steamgames.com/doc/api/steam_api

NexaOS does not expose a separate Steam launcher control inside the NexaCompat
status screen, and does not redistribute Steam client files or game content.

## Current integration limits

These adapters are not yet a complete automatic backend failover system.
The primary Windows Applications manager uses the shared NexaCompat policy
planner and can route supported install/launch operations through Wine or UMU
when the verified runtime inventory and graphics requirements permit it.
The standalone adapter remains a narrow internal integration primitive;
capability-aware application profiles, shared diagnostics/evidence, and
runtime lifecycle management still need further work.

A ready policy plan means only that the currently represented prerequisites
are present. It is not evidence that a specific application/game runs, that a
graphics path works on a particular GPU, or that any publisher has enabled
anti-cheat support.
