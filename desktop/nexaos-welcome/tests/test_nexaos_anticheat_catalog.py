from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from PyQt6.QtWidgets import QApplication

from nexaos_anticheat_catalog import (
    AntiCheatCatalogueDialog, AntiCheatCatalogueError, filter_games,
    load_catalogue, validate_catalogue_data,
)


def sample_snapshot() -> dict:
    return {
        "schema_version": 1,
        "source": {
            "project": "Are We Anti-Cheat Yet?",
            "repository": "AreWeAntiCheatYet/AreWeAntiCheatYet",
            "commit": "a" * 40,
            "retrieved_at": "2026-12-06",
            "license": "MIT",
            "source_url": "https://github.com/AreWeAntiCheatYet/AreWeAntiCheatYet/blob/master/games.json",
            "status_counts": {"Supported": 1, "Denied": 1},
        },
        "games": [
            {
                "name": "Example Supported Game",
                "slug": "example-supported-game",
                "url": "https://example.invalid/game",
                "status": "Supported",
                "anticheats": ["Easy Anti-Cheat"],
                "notes": [["Publisher enabled Linux support", "https://example.invalid/evidence"]],
                "updates": [{"name": "Enabled", "date": "2026-12-01", "reference": ""}],
                "storeIds": {"steam": "123456"},
                "dateChanged": "2026-12-01T00:00:00Z",
            },
            {
                "name": "Example Denied Game",
                "slug": "example-denied-game",
                "url": "",
                "status": "Denied",
                "anticheats": ["Vanguard"],
                "notes": [],
                "updates": [],
                "storeIds": {},
                "dateChanged": "2026-11-30T00:00:00Z",
            },
        ],
    }


class AntiCheatCatalogueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_loads_and_preserves_upstream_status_separately(self) -> None:
        catalogue = validate_catalogue_data(sample_snapshot())
        self.assertEqual(len(catalogue.games), 2)
        self.assertEqual(catalogue.games[0].status, "Supported")
        self.assertEqual(catalogue.source.license, "MIT")

    def test_rejects_duplicate_slugs(self) -> None:
        snapshot = sample_snapshot()
        snapshot["games"].append(dict(snapshot["games"][0]))
        with self.assertRaises(AntiCheatCatalogueError):
            validate_catalogue_data(snapshot)

    def test_rejects_unknown_upstream_status(self) -> None:
        snapshot = sample_snapshot()
        snapshot["games"][0]["status"] = "Guaranteed compatible"
        snapshot["source"]["status_counts"] = {"Guaranteed compatible": 1, "Denied": 1}
        with self.assertRaises(AntiCheatCatalogueError):
            validate_catalogue_data(snapshot)

    def test_rejects_missing_source_metadata(self) -> None:
        snapshot = sample_snapshot()
        snapshot["source"].pop("commit")
        with self.assertRaises(AntiCheatCatalogueError):
            validate_catalogue_data(snapshot)

    def test_filters_by_status_vendor_and_search(self) -> None:
        catalogue = validate_catalogue_data(sample_snapshot())
        self.assertEqual([g.slug for g in filter_games(catalogue.games, status="Supported")],
                         ["example-supported-game"])
        self.assertEqual([g.slug for g in filter_games(catalogue.games, anti_cheat="Vanguard")],
                         ["example-denied-game"])
        self.assertEqual([g.slug for g in filter_games(catalogue.games, query="EASY ANTI")],
                         ["example-supported-game"])

    def test_loads_the_shipped_snapshot_and_checks_all_games(self) -> None:
        path = Path(__file__).resolve().parents[3] / "data" / "anti-cheat" / "are-we-anti-cheat-yet.json"
        catalogue = load_catalogue(path)
        self.assertEqual(len(catalogue.games), 1167)
        self.assertEqual(catalogue.source.commit, "4e999a073a4da561b3aebfc68259fc08ed39ae08")
        self.assertEqual(catalogue.source.status_counts.get("Supported"), 196)
        self.assertEqual(catalogue.source.status_counts.get("Running"), 281)

    def test_dialog_keeps_upstream_and_nexaos_statuses_separate(self) -> None:
        dialog = AntiCheatCatalogueDialog(catalogue=validate_catalogue_data(sample_snapshot()))
        self.assertEqual(dialog.windowTitle(), "Anti-Cheat Game Catalogue")
        self.assertEqual(dialog.games_table.rowCount(), 2)
        self.assertEqual(dialog.games_table.item(0, 1).text(), "Supported")
        self.assertIn("not yet tested", dialog.detail_view.toPlainText())
        self.assertIn("not independently verified", dialog.detail_view.toPlainText())
        dialog.status_filter.setCurrentText("Denied")
        self.assertEqual(dialog.games_table.rowCount(), 1)
        self.assertEqual(dialog.games_table.item(0, 0).text(), "Example Denied Game")
        dialog.search_input.setText("no matching game")
        self.assertEqual(dialog.games_table.rowCount(), 0)
        dialog.close()

    def test_load_catalogue_rejects_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexaos-anticheat-catalogue-") as temporary:
            path = Path(temporary) / "invalid.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(AntiCheatCatalogueError):
                load_catalogue(path)


if __name__ == "__main__":
    unittest.main()
