# NexaCompat UMU/Proton execution adapter

## Current implementation

The Python module \`desktop/nexaos-welcome/nexaos_compat_launchers.py\` provides the first executable game-runtime adapter:

- \`UmuProtonAdapter\` only proceeds when the policy result is \`ready\`, launch is explicitly permitted, and the selected backend is \`umu_proton\`.
- It launches the selected Windows \`.exe\` through the supported \`umu-run <exe> [args...]\` interface, passing each argument separately without a shell.
- Each NexaCompat profile receives its own prefix under \`~/.local/share/nexaos/compat/prefixes/<profile-id>\`.
- \`WINEPREFIX\` and \`GAMEID\` are set for the process. \`STORE\` and \`PROTONPATH\` are included only when explicitly supplied and validated. When no Proton path is selected, UMU keeps its documented default Proton selection.
- Launch arguments are bounded and validated; executable and prefix paths are resolved; the adapter filters inherited environment variables to preserve common desktop-session needs without forwarding loader and Python injection variables.
- The launcher is injectable for unit tests, so CI tests command construction and rejection paths without executing a game.

## Steam-managed runtime handoff

`SteamProtonAdapter` hands Steam the canonical `steam://run/<AppID>` URI through the desktop URL handler. The profile accepts only a numeric, nonzero 32-bit Steam App ID and a bounded NexaCompat profile identifier. It requires a ready plan whose backend is exactly `steam_proton`; the adapter does not construct a custom Wine prefix or start Steam Proton directly. Steam remains responsible for login, entitlement checks, downloads, updates, installed Proton selection, and game lifecycle. CI verifies URI construction and all refusal paths without opening the Steam client.

Steam's Steamworks documentation describes `steam://run/<AppID>` as the Steam relaunch route used by `SteamAPI_RestartAppIfNecessary`: https://partner.steamgames.com/doc/api/steam_api

## Deliberate limits

This is an adapter primitive, not yet the complete game-library integration. The Welcome UI does not yet register and launch game profiles through this adapter. Profiles still need a trusted, versioned catalog and evidence-validation flow; a manually constructed \`CompatibilityPlan\` is not a substitute for that profile trust layer. Steam-managed launch, Lutris install/launch delegation, dependency provisioning, process supervision, and game lifecycle management remain follow-on work. CI tests here do not certify any commercial game or anti-cheat service.

## Upstream interface

UMU documents \`umu-run <FILE> [ARG...]\` and the \`WINEPREFIX\`, \`GAMEID\`, \`PROTONPATH\`, and \`STORE\` environment settings. NexaCompat uses that public interface rather than copying UMU implementation code:

- https://github.com/Open-Wine-Components/umu-launcher/blob/main/docs/umu.1.scd
- https://github.com/Open-Wine-Components/umu-launcher/blob/main/docs/umu.5.scd

## NexaOS image integration

The Debian 13 amd64 live-image build stages upstream UMU Launcher 1.4.4 as a local live-build package. The fetch script verifies the package's SHA-256 against the digest published on the upstream release page and checks its Debian package name, version, and architecture before placing it in `config/packages.chroot/`. The normal no-ISO CI job checks script syntax and the adapter tests; it does not download the package or rebuild the image. Because this is a locally staged third-party package rather than a Debian archive package, upgrades and redistribution notices must continue to be tracked explicitly.

UMU and Proton remain separate upstream components under their own licenses and notices.
