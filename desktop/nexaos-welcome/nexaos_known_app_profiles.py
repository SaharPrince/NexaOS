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
    launch_block_message: str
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
        launch_block_message=(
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
        launch_block_message=(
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
        launch_block_message=(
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
        key="google-chrome",
        display_name="Google Chrome",
        aliases=(
            "Chrome", "Google Chrome", "ChromeSetup",
            "GoogleChromeStandaloneEnterprise", "GoogleChromeStandaloneEnterprise64",
        ),
        runtime_target="native_linux",
        anti_cheat_name=None,
        anti_cheat_profile=None,
        nexaos_state="native_linux_package",
        launch_block_message=(
            "Google Chrome belongs on NexaOS's native Linux application path, "
            "not inside a Windows Wine prefix. Google's Linux requirements include "
            "64-bit Debian 10+ and compatible x86-64/ARM64 systems. Anti-cheat is "
            "not applicable to the browser."
        ),
        source_urls=("https://support.google.com/chrome/answer/95346",),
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
    return _PROFILE_BY_ALIAS.get(normalized)


__all__ = [
    "KNOWN_APPLICATION_PROFILES",
    "KnownApplicationProfile",
    "lookup_known_app_profile",
]
