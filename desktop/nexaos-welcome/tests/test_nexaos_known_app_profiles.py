from __future__ import annotations

import unittest

from nexaos_known_app_profiles import (
    KNOWN_APPLICATION_PROFILES,
    lookup_known_app_profile,
)


class KnownApplicationProfileTests(unittest.TestCase):
    def test_gameloop_stays_unverified_and_does_not_inherit_game_support(self) -> None:
        profile = lookup_known_app_profile(" Tencent GameLoop ")
        self.assertIsNotNone(profile)
        self.assertEqual(profile.key, "gameloop")
        self.assertEqual(profile.anti_cheat_name, "Tencent Protect")
        self.assertEqual(profile.anti_cheat_profile, "unknown")
        self.assertEqual(profile.nexaos_state, "unverified")

    def test_valorant_is_blocked_by_its_kernel_mode_vanguard_requirement(self) -> None:
        profile = lookup_known_app_profile("VALORANT")
        self.assertIsNotNone(profile)
        self.assertEqual(profile.anti_cheat_name, "Riot Vanguard")
        self.assertEqual(profile.anti_cheat_profile, "kernel_mode_driver_required")
        self.assertEqual(profile.nexaos_state, "blocked")
        self.assertIn("kernel-mode driver", profile.launch_block_message)

    def test_roblox_requires_publisher_enablement_and_is_not_bypassed(self) -> None:
        profile = lookup_known_app_profile("Roblox Player")
        self.assertIsNotNone(profile)
        self.assertEqual(profile.anti_cheat_name, "Hyperion")
        self.assertEqual(profile.anti_cheat_profile, "publisher_enablement_required")
        self.assertEqual(profile.nexaos_state, "publisher_enablement_required")
        self.assertIn("will not bypass Hyperion", profile.launch_block_message)

    def test_chrome_is_native_linux_and_anti_cheat_is_not_applicable(self) -> None:
        profile = lookup_known_app_profile("Google Chrome")
        self.assertIsNotNone(profile)
        self.assertEqual(profile.runtime_target, "native_linux")
        self.assertIsNone(profile.anti_cheat_name)
        self.assertIsNone(profile.anti_cheat_profile)
        self.assertEqual(profile.nexaos_state, "native_linux_package")

    def test_matching_is_exact_after_normalization_not_substring_based(self) -> None:
        self.assertIsNone(lookup_known_app_profile("Valorant benchmark tool"))
        self.assertIsNone(lookup_known_app_profile("Chrome extension helper"))
        self.assertIsNone(lookup_known_app_profile(""))
        self.assertIsNone(lookup_known_app_profile(None))  # type: ignore[arg-type]

    def test_every_profile_has_evidence_sources_and_a_launch_gate(self) -> None:
        self.assertEqual(len(KNOWN_APPLICATION_PROFILES), 4)
        for profile in KNOWN_APPLICATION_PROFILES:
            with self.subTest(profile=profile.key):
                self.assertTrue(profile.source_urls)
                self.assertTrue(all(url.startswith("https://") for url in profile.source_urls))
                self.assertTrue(profile.launch_block_message)


if __name__ == "__main__":
    unittest.main()
