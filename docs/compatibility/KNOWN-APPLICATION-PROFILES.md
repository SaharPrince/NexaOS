# Known application compatibility profiles

These application-specific records are NexaOS policy metadata. They are not
merged into the upstream Are We Anti-Cheat Yet? game list, whose community
statuses remain discovery information rather than publisher authorization.

Snapshot reviewed: **December 11, 2026**.

| Application | Anti-cheat / protection | NexaOS policy |
|---|---|---|
| GameLoop | Tencent advertises Tencent Protect for its Android-emulator environment. | **Unverified; blocked through Wine.** The emulator, graphics/accelerator requirements, and each game inside it are separate workloads. A GameLoop protection claim is not proof that the Windows emulator or any specific game supports Linux. |
| VALORANT | Riot Vanguard includes a kernel-mode driver. | **Blocked.** NexaOS will not emulate, spoof, inject, or bypass the Windows driver. A legitimate Riot-supported Linux implementation would be required to change this. |
| Roblox | Roblox uses its own anti-cheat protections and documents that Linux is not a supported PC operating system. | **Publisher enablement required; blocked through Wine.** NexaOS will not disable or bypass Hyperion, use a modified client, or treat a community workaround as publisher approval. |
| Google Chrome (Windows) | Anti-cheat is not applicable. | **Windows application; Wine test path allowed, compatibility unverified.** Use Google's Windows installer (.exe) through the ordinary NexaOS Windows-application path. Test installation, first launch, rendering, media, profile storage, updates, and sign-in before claiming support. |

## Enforcement

The NexaOS known-app profile module performs exact normalized name matching
(not substring guessing). The Windows Applications manager displays these
profiles and blocks known entries from being installed or launched through
Wine, even if an older registry record was manually marked not_required.
Windows Chrome is allowed through the ordinary Wine installer and launch
path. That permission only enables a compatibility attempt; it is not proof
that the current Chrome release installs or runs correctly under Wine. The
native Linux package is not the profile requested here.

GameLoop defaults to unknown, because its advertised emulator protection does
not prove that the emulator or every game is supported on NexaOS. Its embedded
Android games need individual publisher and compatibility review. Valorant
maps to the existing kernel-mode-driver block. Roblox maps to the existing
publisher-enablement gate. These are fail-closed decisions; they do not make
NexaOS an anti-cheat vendor and do not implement an anti-cheat driver.

## Sources

- GameLoop product information: https://www.gameloop.com/product
- GameLoop support: https://www.gameloop.com/en/support
- Riot Vanguard architecture: https://support.riotgames.com/en-us/riot/performance/what-is-vanguard
- VALORANT PC requirements: https://support.riotgames.com/en-us/valorant/support-tools/minimum-recommended-pc-specs
- Roblox PC and OS requirements: https://en.help.roblox.com/hc/en-us/articles/203312800-Computer-Hardware-and-Operating-System-Requirements
- Roblox anti-cheat guidance: https://en.help.roblox.com/hc/en-us/articles/24275616578708-Anti-cheat-Messages
- Roblox developer announcement about Linux and third-party clients: https://devforum.roblox.com/t/an-update-on-automated-action-against-modified-clients/3640609
- Google Chrome Windows installation and system requirements: https://support.google.com/chrome/answer/95346
