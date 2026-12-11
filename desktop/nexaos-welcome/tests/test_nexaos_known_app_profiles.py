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
        self.assertIn("kernel-mode driver", profile.policy_message)

    def test_roblox_requires_publisher_enablement_and_is_not_bypassed(self) -> None:
        profile = lookup_known_app_profile("Roblox Player")
        self.assertIsNotNone(profile)
        self.assertEqual(profile.anti_cheat_name, "Hyperion")
        self.assertEqual(profile.anti_cheat_profile, "publisher_enablement_required")
        self.assertEqual(profile.nexaos_state, "publisher_enablement_required")
        self.assertIn("will not bypass Hyperion", profile.policy_message)

    def test_windows_chrome_uses_wine_without_anti_cheat_and_remains_unverified(self) -> None:
        profile = lookup_known_app_profile("Google Chrome")
        self.assertIsNotNone(profile)
        self.assertEqual(profile.key, "google-chrome-windows")
        self.assertEqual(profile.runtime_target, "windows_application")
        self.assertIsNone(profile.anti_cheat_name)
        self.assertEqual(profile.anti_cheat_profile, "not_required")
        self.assertEqual(profile.nexaos_state, "unverified")
        self.assertTrue(profile.compatibility_path_allowed)
        self.assertIn("Windows Chrome installer (.exe)", profile.policy_message)
        self.assertIn("not yet verified", profile.policy_message)

    def test_fortnite_uses_official_eac_linux_v2_beta_profile(self) -> None:
        profile = lookup_known_app_profile("FortniteClient-Win64-Shipping_EAC")
        self.assertIsNotNone(profile)
        self.assertEqual(profile.key, "fortnite")
        self.assertEqual(profile.runtime_target, "umu_proton_eac_linux_v2")
        self.assertEqual(profile.anti_cheat_name, "Easy Anti-Cheat Linux v2")
        self.assertEqual(profile.anti_cheat_profile, "easy_anti_cheat_linux_v2")
        self.assertTrue(profile.compatibility_path_allowed)
        self.assertEqual(profile.nexaos_state, "official_linux_beta_host_gated")
        self.assertIn("December 2, 2026", profile.policy_message)
        self.assertIn("tournament play is not yet supported", profile.policy_message)

    def test_old_and_new_microsoft_office_releases_share_unverified_windows_profile(self) -> None:
        names = (
            "MS Office",
            "Office 2003",
            "Microsoft Office 2007 Professional",
            "Microsoft Office 2010 Professional Plus",
            "Office 2016",
            "Office 2019",
            "Office LTSC 2021",
            "Office LTSC 2024",
            "Microsoft 365 Apps for enterprise",
            "Microsoft Word",
            "WINWORD",
        )
        for name in names:
            with self.subTest(name=name):
                profile = lookup_known_app_profile(name)
                self.assertIsNotNone(profile)
                self.assertEqual(profile.key, "microsoft-office-windows")
                self.assertEqual(profile.anti_cheat_profile, "not_required")
                self.assertTrue(profile.compatibility_path_allowed)
                self.assertEqual(profile.nexaos_state, "unverified")
        self.assertIsNone(lookup_known_app_profile("Office supply inventory"))
        self.assertIsNone(lookup_known_app_profile("UnrelatedOfficeWidget"))

    def test_matching_is_exact_after_normalization_not_substring_based(self) -> None:
        self.assertIsNone(lookup_known_app_profile("Valorant benchmark tool"))
        self.assertIsNone(lookup_known_app_profile("Chrome extension helper"))
        self.assertIsNone(lookup_known_app_profile(""))
        self.assertIsNone(lookup_known_app_profile(None))  # type: ignore[arg-type]

    def test_every_profile_has_evidence_sources_and_a_launch_gate(self) -> None:
        self.assertEqual(len(KNOWN_APPLICATION_PROFILES), 6)
        for profile in KNOWN_APPLICATION_PROFILES:
            with self.subTest(profile=profile.key):
                self.assertTrue(profile.source_urls)
                self.assertTrue(all(url.startswith("https://") for url in profile.source_urls))
                self.assertTrue(profile.policy_message)
                self.assertEqual(
                    profile.compatibility_path_allowed,
                    profile.key in {
                        "google-chrome-windows",
                        "fortnite",
                        "microsoft-office-windows",
                    },
                )


if __name__ == "__main__":
    unittest.main()
