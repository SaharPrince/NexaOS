#!/usr/bin/env python3
"""Evidence-backed compatibility policy for a small set of known applications.

This is NexaOS-owned policy metadata. It is separate from the upstream community
anti-cheat catalogue: community game status is not publisher permission.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class KnownApplicationProfile:
    key: str
    display_name: str
    aliases: tuple[str, ...]
    runtime_target: str
    anti_cheat_name: str | None
    anti_cheat_profile: str | None
    nexaos_state: str
    compatibility_path_allowed: bool
    policy_message: str
    source_urls: tuple[str, ...]


KNOWN_APPLICATION_PROFILES: tuple[KnownApplicationProfile, ...] = (
    KnownApplicationProfile(
        key="gameloop",
        display_name="GameLoop",
        aliases=("GameLoop", "Game Loop", "Tencent GameLoop", "GameLoopInstaller"),
        runtime_target="windows_android_emulator",
        anti_cheat_name="Tencent Protect",
        anti_cheat_profile="unknown",
        nexaos_state="unverified",
        compatibility_path_allowed=False,
        policy_message=(
            "GameLoop advertises Tencent Protect for its Android-emulator environment, "
            "but that does not establish Linux compatibility for the Windows emulator, "
            "its graphics/accelerator components, or any individual Android game. "
            "NexaOS keeps this workload unverified and blocks running it through Wine. "
            "Each game needs its own publisher-approved compatibility evidence."
        ),
        source_urls=(
            "https://www.gameloop.com/product",
            "https://www.gameloop.com/en/support",
        ),
    ),
    KnownApplicationProfile(
        key="valorant",
        display_name="VALORANT",
        aliases=("VALORANT", "Valorant", "Install VALORANT", "VALORANT installer"),
        runtime_target="windows_game",
        anti_cheat_name="Riot Vanguard",
        anti_cheat_profile="kernel_mode_driver_required",
        nexaos_state="blocked",
        compatibility_path_allowed=False,
        policy_message=(
            "VALORANT is blocked on NexaOS. Riot documents Vanguard as including "
            "a kernel-mode driver and lists Windows as the supported PC operating "
            "system. NexaOS will not emulate, spoof, inject, or bypass that driver. "
            "This can only change with a legitimate Riot-supported Linux integration."
        ),
        source_urls=(
            "https://support.riotgames.com/en-us/riot/performance/what-is-vanguard",
            "https://support.riotgames.com/en-us/valorant/support-tools/minimum-recommended-pc-specs",
        ),
    ),
    KnownApplicationProfile(
        key="roblox",
        display_name="Roblox",
        aliases=(
            "Roblox", "Roblox Player", "RobloxPlayerBeta",
            "RobloxPlayerInstaller", "Roblox Player Installer",
        ),
        runtime_target="windows_game",
        anti_cheat_name="Hyperion",
        anti_cheat_profile="publisher_enablement_required",
        nexaos_state="publisher_enablement_required",
        compatibility_path_allowed=False,
        policy_message=(
            "The Windows Roblox client is not an approved NexaOS/Wine workload. "
            "Roblox's published requirements say Linux is unsupported, and its "
            "anti-cheat guidance requires an official, unmodified client. NexaOS "
            "will not bypass Hyperion or treat a community workaround as publisher "
            "authorization. Reassess only if Roblox provides supported Linux enablement."
        ),
        source_urls=(
            "https://en.help.roblox.com/hc/en-us/articles/203312800-Computer-Hardware-and-Operating-System-Requirements",
            "https://en.help.roblox.com/hc/en-us/articles/24275616578708-Anti-cheat-Messages",
            "https://devforum.roblox.com/t/an-update-on-automated-action-against-modified-clients/3640609",
        ),
    ),
    KnownApplicationProfile(
        key="google-chrome-windows",
        display_name="Google Chrome (Windows)",
        aliases=(
            "Chrome", "Google Chrome", "ChromeSetup",
            "ChromeStandaloneSetup", "ChromeStandaloneSetup64", "ChromeStandaloneSetup32",
            "GoogleChromeStandaloneEnterprise", "GoogleChromeStandaloneEnterprise64",
        ),
        runtime_target="windows_application",
        anti_cheat_name=None,
        anti_cheat_profile="not_required",
        nexaos_state="unverified",
        compatibility_path_allowed=True,
        policy_message=(
            "Use Google's Windows Chrome installer (.exe) through the normal NexaOS "
            "Windows-application/Wine workflow. Chrome has no game anti-cheat requirement. "
            "Wine installation and browser operation are not yet verified by NexaOS; "
            "validate installer completion, first launch, web rendering, media, profile "
            "storage, updates, and sign-in before claiming compatibility."
        ),
        source_urls=("https://support.google.com/chrome/answer/95346",),
    ),
    KnownApplicationProfile(
        key="fortnite",
        display_name="Fortnite (Windows via Proton)",
        aliases=(
            "Fortnite",
            "Fortnite Client",
            "FortniteClient",
            "FortniteClient-Win64-Shipping",
            "FortniteClient-Win64-Shipping_EAC",
            "FortniteClient-Win64-Shipping_BE",
        ),
        runtime_target="umu_proton_eac_linux_v2",
        anti_cheat_name="Easy Anti-Cheat Linux v2",
        anti_cheat_profile="easy_anti_cheat_linux_v2",
        nexaos_state="official_linux_beta_host_gated",
        compatibility_path_allowed=True,
        policy_message=(
            "Epic officially enabled the Windows Fortnite build on Linux through "
            "Proton in beta on December 2, 2026. NexaOS routes this profile through "
            "the EAC Linux v2 policy, not the legacy Windows kernel-driver route. "
            "A launch remains blocked until NexaOS can verify every Epic host "
            "requirement, the official EAC systemd service installed by the game "
            "flow, and publisher evidence for the installed game build. The current "
            "NexaOS detector intentionally leaves signing-key, kernel/module "
            "signature, and vendor-service evidence unknown where it cannot prove "
            "them. Epic says tournament play is not yet supported on Linux."
        ),
        source_urls=(
            "https://www.epicgames.com/help/c-34254770/c-38015632/linux-a22610900",
            "https://onlineservices.epicgames.com/news/eac-linux-v2-brings-fortnite-to-linux-in-beta",
            "https://onlineservices.epicgames.com/news/introducing-easy-anti-cheat-linux-v2",
        ),
    ),
    KnownApplicationProfile(
        key="microsoft-office-windows",
        display_name="Microsoft Office (Windows)",
        aliases=(
            "Microsoft Office", "MS Office", "Office",
            "Microsoft 365", "Microsoft 365 Apps", "Microsoft 365 Apps for business",
            "Microsoft 365 Apps for enterprise", "Office 365", "Office365",
            "OfficeSetup", "Office ClickToRun", "Office LTSC",
            "Office 97", "Office 2000", "Office XP", "Office 2003", "Office 2007",
            "Office 2010", "Office 2013", "Office 2016", "Office 2019",
            "Office 2021", "Office 2024", "Office LTSC 2021", "Office LTSC 2024",
            "Office Home 2024", "Office Home and Student 2024",
            "Office Home and Business 2024", "Office Professional 2024",
            "Office Professional Plus 2024", "Office Standard 2024",
            "Microsoft Office LTSC Professional Plus 2024",
            "Microsoft Word", "Microsoft Excel", "Microsoft PowerPoint",
            "Microsoft Outlook", "Microsoft Access", "Microsoft Publisher",
            "Microsoft OneNote", "Microsoft Project", "Microsoft Visio",
            "WINWORD", "EXCEL", "POWERPNT", "OUTLOOK", "MSACCESS",
            "MSPUB", "ONENOTE", "WINPROJ", "VISIO",
        ),
        runtime_target="windows_application",
        anti_cheat_name=None,
        anti_cheat_profile="not_required",
        nexaos_state="unverified",
        compatibility_path_allowed=True,
        policy_message=(
            "NexaOS recognizes legacy Microsoft Office releases, Office LTSC, "
            "and Microsoft 365 Apps as Windows desktop application workloads. "
            "Anti-cheat is not applicable. Installation and feature compatibility "
            "must be verified for each exact edition/build. Older MSI-based releases "
            "and newer Click-to-Run releases use different installation technology; "
            "a successful installer launch does not prove Word, Excel, Outlook, "
            "activation, add-ins, printing, macros, OneDrive, or updates work. "
            "Use a genuine Microsoft installer and valid license."
        ),
        source_urls=(
            "https://support.microsoft.com/en-us/office/system-requirements/office-suites",
            "https://support.microsoft.com/en-us/office/lifecycle/office-2024-and-office-ltsc-2024-faq",
            "https://learn.microsoft.com/en-us/office/ltsc/2024/overview",
        ),
    ),
)


def _normalize_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.casefold())


_PROFILE_BY_ALIAS = {
    _normalize_name(alias): profile
    for profile in KNOWN_APPLICATION_PROFILES
    for alias in (profile.display_name, *profile.aliases)
}


def lookup_known_app_profile(name: str) -> KnownApplicationProfile | None:
    """Return an exact normalized product-name match; never guess by substring."""
    if not isinstance(name, str):
        return None
    normalized = _normalize_name(name.strip())
    if not normalized:
        return None
    matched = _PROFILE_BY_ALIAS.get(normalized)
    if matched is not None:
        return matched

    # Game binaries vary their suffix across shipping/EAC/BattlEye builds.
    # Restrict this family match to the known Fortnite executable prefix.
    if normalized.startswith("fortniteclientwin64shipping"):
        return _PROFILE_BY_ALIAS["fortnite"]

    # Microsoft publishes both versioned perpetual suites and Microsoft 365
    # Apps. Match the known product family and a bounded set of release/edition
    # tokens; do not classify arbitrary programs merely containing "office".
    office_prefixes = ("microsoftoffice", "msoffice", "office")
    for prefix in office_prefixes:
        if not normalized.startswith(prefix):
            continue
        suffix = normalized[len(prefix):]
        if suffix == "":
            return _PROFILE_BY_ALIAS["microsoftoffice"]
        allowed_suffix = re.fullmatch(
            r"(?:(?:19|20)\d{2}|xp|365)?"
            r"(?:home|student|business|professional|professionalplus|standard|"
            r"ltsc|enterprise|apps|retail|volume|proplus|homeandstudent|"
            r"homeandbusiness|forenterprise|forbusiness)*"
            r"(?:(?:19|20)\d{2})?",
            suffix,
        )
        if allowed_suffix is not None:
            return _PROFILE_BY_ALIAS["microsoftoffice"]

    if normalized in {
        "microsoft365apps", "microsoft365appsforbusiness",
        "microsoft365appsforenterprise", "microsoft365",
    }:
        return _PROFILE_BY_ALIAS["microsoftoffice"]
    return None


__all__ = [
    "KNOWN_APPLICATION_PROFILES",
    "KnownApplicationProfile",
    "lookup_known_app_profile",
]
