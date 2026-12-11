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


| Fortnite (Windows) | Easy Anti-Cheat Linux v2 | **Official Linux beta; NexaOS host-gated.** Epic enabled the Windows build through Proton on Linux on December 2, 2026. NexaOS selects its EAC Linux v2 profile and UMU/Proton route, but will not launch until the required host evidence, official game-installed systemd service, and installed-build publisher evidence are verified. Linux tournament play is not yet supported by Epic. |
| Microsoft Office (Windows) | Anti-cheat is not applicable. | **Old and new desktop releases are recognized for Wine testing, but unverified per edition/build.** Includes Office 97/2000/XP/2003/2007/2010/2013/2016/2019/2021/2024, Office LTSC, and Microsoft 365 Apps. Older MSI installers and newer Click-to-Run installers are separate test paths. |

### Fortnite EAC Linux v2 gate

Fortnite is no longer classified like VALORANT: Epic officially documents a
Linux beta for the Windows game through Proton from December 2, 2026. NexaOS
uses the existing EAC Linux v2 policy, which is distinct from a Windows
kernel-driver translation. The host must prove Secure Boot, recognized
signing keys, kernel and loaded-module signatures, TPM 2.0, measured boot,
IOMMU with passthrough disabled, kernel lockdown integrity, disabled kexec,
BPF LSM, systemd, and the official EAC vendor service. NexaOS does not fabricate
missing signature evidence, install a substitute anti-cheat service, or
override unknown publisher/build evidence. The current host detector still
reports some of these checks as unknown, so an actual Fortnite launch may
remain blocked until the official setup and verification integration are
complete. Epic also says tournament play is not yet supported on Linux.

### Microsoft Office version coverage

The Windows application profile recognizes both older perpetual releases
and newer Microsoft 365 / Office LTSC editions. This is a compatibility
target, not a claim that every Office version installs or works. Office 2016
and older MSI-based installation paths differ from modern Click-to-Run
deployment used by newer editions. NexaOS tests those installer paths
separately and keeps activation, sign-in, Word/Excel/Outlook workflows,
macros, add-ins, printing, OneDrive, and updates unverified until each exact
edition/build passes the real application suite.

Additional official references:

- Epic Fortnite Linux beta (December 2, 2026): https://www.epicgames.com/help/c-34254770/c-38015632/linux-a22610900
- Epic EAC Linux v2 requirements and recognized signing-key information: https://onlineservices.epicgames.com/news/introducing-easy-anti-cheat-linux-v2
- Microsoft Office suite versions and lifecycle: https://support.microsoft.com/en-us/office/system-requirements/office-suites
- Office 2024 and LTSC 2024 details: https://support.microsoft.com/en-us/office/lifecycle/office-2024-and-office-ltsc-2024-faq
- Office LTSC 2024 installation technology: https://learn.microsoft.com/en-us/office/ltsc/2024/overview
