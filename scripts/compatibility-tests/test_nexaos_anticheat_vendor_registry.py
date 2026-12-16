from __future__ import annotations
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from nexaos_anticheat_registry import RegistryError, find_systems, load_registry, validate_registry  # noqa: E402

DATA = ROOT / "data" / "anti-cheat"

class VendorRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = load_registry(DATA / "vendor-registry.json")

    def test_every_upstream_label_and_record_count_is_preserved(self):
        source = json.loads((DATA / "are-we-anti-cheat-yet.json").read_text(encoding="utf-8"))
        expected = {}
        for game in source["games"]:
            for label in game["anticheats"]:
                expected[label] = expected.get(label, 0) + 1
        actual = {
            entry["label"]: entry["game_record_count"]
            for system in self.registry["systems"]
            for entry in system["community_labels"]
        }
        self.assertEqual(self.registry["source"]["commit"], source["source"]["commit"])
        self.assertEqual(self.registry["source"]["tracked_games"], len(source["games"]))
        self.assertEqual(self.registry["source"]["distinct_source_labels"], len(expected))
        self.assertEqual(actual, expected)

    def test_reviewed_profiles_have_evidence_and_title_enablement_gate(self):
        reviewed = [s for s in self.registry["systems"] if s["review_state"] == "primary_source_reviewed"]
        self.assertGreaterEqual(len(reviewed), 8)
        for system in reviewed:
            self.assertTrue(system["modes"], system["name"])
            for mode in system["modes"]:
                self.assertTrue(mode["evidence"])
                self.assertIs(mode["publisher_enablement_required"], True)
                self.assertTrue(all(item["url"].startswith("https://") for item in mode["evidence"]))

    def test_legacy_eac_and_linux_v2_are_separate(self):
        system = find_systems(self.registry, "Easy Anti-Cheat")[0]
        ids = {mode["id"] for mode in system["modes"]}
        self.assertIn("eac-legacy-linux-client", ids)
        self.assertIn("eac-linux-v2", ids)

    def test_unreviewed_label_has_no_invented_implementation(self):
        system = find_systems(self.registry, "XIGNCODE3")[0]
        self.assertEqual(system["review_state"], "community_discovery_only")
        self.assertEqual(system["modes"], [])

    def test_windows_specific_profiles_are_not_marked_compatible(self):
        expected = {
            "Vanguard": "no_vendor_supported_linux_path_documented",
            "FACEIT": "vendor_documentation_says_windows_10_11_only",
            "Hyperion": "developer_states_full_feature_set_does_not_work_under_wine",
        }
        for name, state in expected.items():
            self.assertEqual(find_systems(self.registry, name)[0]["modes"][0]["linux_support"], state)

    def test_rejects_missing_evidence_and_unreviewed_modes(self):
        broken = json.loads((DATA / "vendor-registry.json").read_text(encoding="utf-8"))
        next(s for s in broken["systems"] if s["name"] == "Easy Anti-Cheat")["modes"][0]["evidence"] = []
        with self.assertRaises(RegistryError):
            validate_registry(broken)
        broken = json.loads((DATA / "vendor-registry.json").read_text(encoding="utf-8"))
        next(s for s in broken["systems"] if s["review_state"] == "community_discovery_only")["modes"] = [{"id":"made-up"}]
        with self.assertRaises(RegistryError):
            validate_registry(broken)

    def test_rejects_duplicate_source_label(self):
        broken = json.loads((DATA / "vendor-registry.json").read_text(encoding="utf-8"))
        broken["systems"][1]["community_labels"].append(broken["systems"][0]["community_labels"][0])
        with self.assertRaises(RegistryError):
            validate_registry(broken)

if __name__ == "__main__":
    unittest.main()
