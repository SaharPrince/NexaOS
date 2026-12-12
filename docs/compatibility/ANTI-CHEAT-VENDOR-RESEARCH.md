# NexaCompat anti-cheat vendor research

**Review date:** 2026-12-12  
**Discovery source:** Are We Anti-Cheat Yet? snapshot commit 4e999a073a4da561b3aebfc68259fc08ed39ae08, retrieved 2026-12-06.

## Scope and method

The bundled community snapshot contains 1,167 game records and 68 distinct anti-cheat labels. These labels form a discovery inventory—not proof that a label is a vendor, a complete technical description or evidence of Linux support. The vendor registry preserves all exact labels and their record counts.

A technical profile is added only after review of a primary vendor/platform source or a clearly attributed statement by vendor engineering staff. Unreviewed names remain community-discovery-only and have no implementation mode. A missing public Linux support statement is not treated as a vendor denial.

## Primary-source findings

| System | Documented facts | NexaCompat direction |
|---|---|---|
| Easy Anti-Cheat legacy | Epic and Valve document Wine/Proton support through a game-specific Linux client module; publishers opt in and ship the matching module. | Require exact title/build evidence; use the common Proton path only for enabled builds. |
| Easy Anti-Cheat Linux v2 | Epic's Dec 2, 2026 Fortnite beta uses a vendor-managed Linux host-integrity path, BPF LSM and an Epic-managed service. | Keep separate from legacy EAC; integrate through Epic's distribution process. |
| BattlEye | Valve documents Proton integration with a manual configuration step for every title coordinated with Valve or BattlEye. | Require per-title configuration evidence. |
| Valve Anti-Cheat (VAC) | Reviewed Valve Proton guidance does not grant blanket VAC-on-Proton certification. | Require exact evidence and repeatable title tests. |
| Riot Vanguard | Riot describes a user-mode client, kernel-mode driver and platform-trust component. | Wait for a vendor-supported Linux implementation; do not translate the Windows driver. |
| FACEIT Anti-Cheat | FACEIT says its anti-cheat is available only for Windows 10 and 11 and documents TPM, Secure Boot and DMA/IOMMU requirements. | Do not report Wine/Proton support. |
| EA Javelin | EA documents a Windows installer, incompatible-driver checks, software denylisting and unsigned/expired-driver issues. The cited help page does not disclose its full internal architecture. | Do not guess private architecture or replace integrity checks. |
| RICOCHET | Activision documents server-side analytics/detections and a PC kernel-level driver for protected PC titles. | Require an Activision-approved Linux path. |
| Ubisoft Anti-Cheat | Ubisoft documents an in-house kernel-mode driver and native Windows requirements with Code Integrity/driver-signature enforcement. | Do not claim Wine/Proton compatibility under current vendor requirements. |
| Roblox Hyperion | A Roblox engineer says the full feature set does not work under Wine because it relies on Windows behavior Wine does not implement. | Do not weaken or bypass Hyperion; require Roblox's own Linux support. |

## Long-tail research queue

The discovery set also includes nProtect GameGuard, XIGNCODE3, PunkBuster, X-Trap, Arkos, Anti-Cheat Expert, Nexon Game Security, SARD, ESL Wire, FairFight, AhnLab HackShield, Warden, NEAC Protect, Denuvo Anti-Cheat, Fredaikis Anti-Cheat, AnyBrain, MY.GAMES Anti-Cheat, TenProtect, EQU8, NetEase products and many smaller/in-house labels.

All original labels are preserved in the registry. No architecture or compatibility promise is inferred for the long tail until primary-source research is added.

## Engineering rules

1. Identify the exact anti-cheat product and mode, not just its label.
2. Require exact publisher/game-build enablement for any supported Linux path.
3. Keep vendor requirements separate; do not apply EAC Linux v2 requirements to unrelated products.
4. Never patch, disable, spoof, intercept or bypass anti-cheat checks; never load an unsupported Windows kernel driver.
5. Test install, anti-cheat initialization, authentication, match entry, gameplay and clean exit as distinct outcomes.
6. Re-test after relevant game, anti-cheat, Proton, kernel or graphics-driver updates.
7. A CI pass validates NexaOS-owned logic; it is not vendor attestation or protected online gameplay.

## Primary sources

- Epic EOS, Anti-Cheat Interfaces — Linux Wine/Proton support: https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/anti-cheat-interfaces
- Epic, EAC Linux v2 requirements: https://onlineservices.epicgames.com/news/introducing-easy-anti-cheat-linux-v2
- Epic, EAC Linux v2 brings Fortnite to Linux in Beta: https://onlineservices.epicgames.com/news/eac-linux-v2-brings-fortnite-to-linux-in-beta
- Valve Steamworks, Steam Hardware and Proton: https://partner.steamgames.com/doc/steamhardware/proton
- Riot Games, A Message About Vanguard: https://www.riotgames.com/en/news/a-message-about-vanguard-from-our-security-privacy-teams
- FACEIT, What is FACEIT Anti-Cheat?: https://support.faceit.com/hc/en-us/articles/9394666828188-What-is-FACEIT-Anti-cheat-and-how-does-it-work
- FACEIT, Windows Security Requirements FAQ: https://support.faceit.com/hc/en-us/articles/23117181142556-Windows-Security-Requirements-FAQ
- EA Help, Javelin anti-cheat for PC: https://help.ea.com/en/articles/platforms/pc-ea-anticheat/
- Activision Support, RICOCHET overview: https://support.activision.com/articles/ricochet-overview
- Ubisoft, Anti-Cheat: https://www.ubisoft.com/en-us/company/social-impact/anti-cheat
- Roblox Developer Forum, Roblox engineer statement on Hyperion and Wine: https://devforum.roblox.com/t/roblox-on-linux-everything-summarized-in-1-post-updated/3236696/42
