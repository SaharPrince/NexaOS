from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from nexaos_umu_database import (
    DATASET_REVISION, DATASET_URL, MAX_DATASET_BYTES, SUPPORTED_UMU_STORES,
    UmuGameDatabaseClient, UmuGameDatabaseError, normalize_game_title,
    parse_umu_game_database, validate_umu_game_profile, validate_umu_game_selection,
)

CSV = (
    "TITLE,STORE,CODENAME,UMU_ID,COMMON ACRONYM (Optional),NOTE (Optional),EXE_STRINGS (Optional)\n"
    "Example Game,egs,ExampleApp,umu-12345,eg,\"Epic build\",\"\"\n"
    "Example Game,none,none,umu-example,eg,\"Standalone build\",\"\"\n"
    "Another Game,gog,123456,umu-another,,\"GOG product\",\"\"\n"
).encode("utf-8")


class FakeResponse:
    def __init__(self, payload: bytes, url: str = DATASET_URL):
        self.payload = payload
        self.url = url
        self.headers = {"Content-Length": str(len(payload))}
        self.status = 200

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def geturl(self) -> str:
        return self.url

    def read(self, size: int = -1) -> bytes:
        return self.payload if size < 0 else self.payload[:size]


class UmuGameDatabaseClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="nexa-umu-cache-")
        self.cache_path = Path(self.temporary.name) / "cache" / "umu-database.csv"
        self.calls = 0

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def opener(self, payload: bytes = CSV, url: str = DATASET_URL):
        def open_request(_request, timeout):
            self.calls += 1
            return FakeResponse(payload, url)
        return open_request

    def test_downloads_validates_and_atomically_caches_metadata(self) -> None:
        client = UmuGameDatabaseClient(cache_path=self.cache_path, opener=self.opener())
        first = client.load()
        self.assertEqual(first.source, "upstream_download")
        self.assertFalse(first.stale)
        self.assertEqual(first.revision, DATASET_REVISION)
        self.assertEqual(self.calls, 1)
        self.assertTrue(self.cache_path.is_file())
        self.assertEqual(self.cache_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.cache_path.parent.stat().st_mode & 0o777, 0o700)
        second = client.load()
        self.assertEqual(second.source, "private_cache")
        self.assertEqual(self.calls, 1)

    def test_exact_title_and_store_match_is_required(self) -> None:
        snapshot = UmuGameDatabaseClient(cache_path=self.cache_path, opener=self.opener()).load()
        self.assertEqual([x.umu_id for x in snapshot.find_exact("example game", "egs")], ["umu-12345"])
        self.assertEqual([x.umu_id for x in snapshot.find_exact("Example Game", "none")], ["umu-example"])
        self.assertEqual(snapshot.find_exact("Example Game", "gog"), ())
        self.assertEqual(snapshot.find_exact("Example", "egs"), ())

    def test_title_normalization_is_exact_not_substring_based(self) -> None:
        self.assertEqual(normalize_game_title("Horizon Zero Dawn™"), "horizonzerodawn")
        self.assertNotEqual(
            normalize_game_title("Example Game benchmark"),
            normalize_game_title("Example Game"),
        )

    def test_stale_cache_is_used_when_upstream_is_unavailable(self) -> None:
        UmuGameDatabaseClient(cache_path=self.cache_path, opener=self.opener()).load()
        def unavailable(_request, timeout):
            raise OSError("offline test")
        stale = UmuGameDatabaseClient(
            cache_path=self.cache_path,
            opener=unavailable,
            clock=lambda: time.time() + 100_000,
            cache_max_age_seconds=1,
        ).load()
        self.assertEqual(stale.source, "stale_private_cache")
        self.assertTrue(stale.stale)
        self.assertEqual(stale.find_exact("Example Game", "egs")[0].umu_id, "umu-12345")

    def test_rejects_untrusted_redirect_host_and_path(self) -> None:
        urls = (
            "https://example.invalid/umu-database.csv",
            "https://raw.githubusercontent.com/another-owner/other-repo/main/umu-database.csv",
        )
        for url in urls:
            client = UmuGameDatabaseClient(cache_path=self.cache_path, opener=self.opener(url=url))
            with self.subTest(url=url), self.assertRaises(UmuGameDatabaseError):
                client.load()
            self.assertFalse(self.cache_path.exists())

    def test_rejects_oversized_download_before_cache_write(self) -> None:
        client = UmuGameDatabaseClient(
            cache_path=self.cache_path,
            opener=self.opener(payload=b"x" * (MAX_DATASET_BYTES + 1)),
        )
        with self.assertRaises(UmuGameDatabaseError):
            client.load()
        self.assertFalse(self.cache_path.exists())

    def test_rejects_invalid_csv_headers_stores_and_ids(self) -> None:
        invalid = (
            b"TITLE,STORE\nExample Game,egs\n",
            b"TITLE,STORE,CODENAME,UMU_ID\nExample Game,egs,app,invalid-id\n",
            b"TITLE,STORE,CODENAME,UMU_ID\nExample Game,untrusted,app,umu-123\n",
        )
        for payload in invalid:
            with self.subTest(payload=payload), self.assertRaises(UmuGameDatabaseError):
                parse_umu_game_database(payload)

    def test_rejects_symlinked_cache_file(self) -> None:
        self.cache_path.parent.mkdir(mode=0o700, parents=True)
        outside = Path(self.temporary.name) / "outside.csv"
        outside.write_bytes(CSV)
        self.cache_path.symlink_to(outside)
        with self.assertRaises(UmuGameDatabaseError):
            UmuGameDatabaseClient(cache_path=self.cache_path, opener=self.opener()).load()


class UmuGameProfileValidationTests(unittest.TestCase):
    def test_supported_store_catalogue_contains_upstream_ids(self) -> None:
        self.assertTrue({
            "amazon", "battlenet", "ea", "egs", "gog", "humble",
            "itchio", "none", "steam", "ubisoft", "umu", "zoomplatform",
        }.issubset(set(SUPPORTED_UMU_STORES)))

    def test_optional_profile_can_be_cleared_and_complete_profile_is_valid(self) -> None:
        self.assertEqual(validate_umu_game_profile(None, None, None, None), (None, None, None, None))
        self.assertEqual(
            validate_umu_game_profile("umu-12345", "egs", "ExampleApp", DATASET_REVISION),
            ("umu-12345", "egs", "ExampleApp", DATASET_REVISION),
        )

    def test_rejects_partial_or_invalid_profile_metadata(self) -> None:
        invalid = (
            ("umu-12345", None, "ExampleApp", DATASET_REVISION),
            ("12345", "egs", "ExampleApp", DATASET_REVISION),
            ("umu-12345", "unknown-store", "ExampleApp", DATASET_REVISION),
            ("umu-12345", "egs", "../outside", DATASET_REVISION),
            ("umu-12345", "egs", "ExampleApp", "not-a-commit"),
        )
        for values in invalid:
            with self.subTest(values=values), self.assertRaises(ValueError):
                validate_umu_game_profile(*values)

    def test_environment_profile_requires_both_game_id_and_store(self) -> None:
        self.assertEqual(validate_umu_game_selection(None, None), (None, None))
        self.assertEqual(validate_umu_game_selection("umu-genshin", "none"), ("umu-genshin", "none"))
        with self.assertRaises(ValueError):
            validate_umu_game_selection("umu-genshin", None)


if __name__ == "__main__":
    unittest.main()
