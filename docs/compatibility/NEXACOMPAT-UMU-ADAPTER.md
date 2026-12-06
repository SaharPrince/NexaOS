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
- Each workload gets a private prefix under
  `~/.local/share/nexaos/compat/prefixes/<profile-id>`. Unifying this with
  the Windows Applications prefix lifecycle is still pending.
- Inherited environment variables are filtered to preserve the desktop
  session without forwarding loader and Python injection overrides.
- Tests use a stub executable and never start a real commercial application.

UMU documents `umu-run <FILE> [ARG...]`, and documents `WINEPREFIX`,
`GAMEID`, `PROTONPATH`, and `STORE` as optional environment settings:
https://github.com/Open-Wine-Components/umu-launcher/blob/main/docs/umu.1.scd

When `PROTONPATH` is omitted, UMU's documented default is its UMU-Proton
runtime. NexaOS currently pins and verifies the UMU launcher package
(`python3-umu-launcher 1.4.4-1`) but does not yet pre-stage or version-lock
the separate UMU-Proton distribution and its Steam Linux Runtime cache. Full
offline-ready provisioning, integrity checks, updates, and rollback for those
payloads remain required before claiming that the UMU path is completely
preconfigured.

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
The primary Windows Applications manager currently installs and launches
through system Wine after repairing the fixed Wine/DXVK baseline. It does not
yet automatically switch an application to UMU or Steam when a per-application
profile requires a different backend. The unified planner, internal adapter
primitives, and component inventory are in place, but capability-aware profile
selection, shared prefix lifecycle, and full Proton runtime provisioning
remain follow-on work.

A ready policy plan means only that the currently represented prerequisites
are present. It is not evidence that a specific application/game runs, that a
graphics path works on a particular GPU, or that any publisher has enabled
anti-cheat support.
