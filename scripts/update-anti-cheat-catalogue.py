#!/usr/bin/env python3
"""Validate or refresh NexaOS's MIT-licensed anti-cheat game snapshot.

Default operation is offline validation. Pass --refresh explicitly to download
the current upstream games.json and its latest commit identifier.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

REPOSITORY = "AreWeAntiCheatYet/AreWeAntiCheatYet"
BRANCH = "master"
GAMES_URL = f"https://raw.githubusercontent.com/{REPOSITORY}/{BRANCH}/games.json"
COMMITS_URL = f"https://api.github.com/repos/{REPOSITORY}/commits?path=games.json&per_page=1"
KNOWN_STATUSES = {"Supported", "Running", "Broken", "Denied", "Planned"}
DEFAULT_SNAPSHOT = Path(__file__).resolve().parents[1] / "data" / "anti-cheat" / "are-we-anti-cheat-yet.json"
MAX_DOWNLOAD_BYTES = 8 * 1024 * 1024


class CatalogueValidationError(ValueError):
    pass


def validate_games(games: object) -> dict[str, int]:
    if not isinstance(games, list) or not games:
        raise CatalogueValidationError("games.json must contain a non-empty array")
    slugs: set[str] = set()
    counts: Counter[str] = Counter()
    for index, game in enumerate(games):
        prefix = f"games[{index}]"
        if not isinstance(game, dict):
            raise CatalogueValidationError(f"{prefix} must be an object")
        for field in ("name", "slug", "status"):
            if not isinstance(game.get(field), str) or not game[field].strip():
                raise CatalogueValidationError(f"{prefix}.{field} must be a non-empty string")
        if game["status"] not in KNOWN_STATUSES:
            raise CatalogueValidationError(f"{prefix}.status is unknown: {game['status']}")
        if game["slug"] in slugs:
            raise CatalogueValidationError(f"duplicate game slug: {game['slug']}")
        slugs.add(game["slug"])
        if not isinstance(game.get("anticheats"), list) or any(
            not isinstance(value, str) or not value.strip() for value in game["anticheats"]
        ):
            raise CatalogueValidationError(f"{prefix}.anticheats must be a string array")
        if not isinstance(game.get("notes", []), list):
            raise CatalogueValidationError(f"{prefix}.notes must be an array")
        if not isinstance(game.get("updates", []), list):
            raise CatalogueValidationError(f"{prefix}.updates must be an array")
        if not isinstance(game.get("storeIds", {}), dict):
            raise CatalogueValidationError(f"{prefix}.storeIds must be an object")
        counts[game["status"]] += 1
    return dict(sorted(counts.items()))


def validate_snapshot(snapshot: object) -> tuple[dict, dict[str, int]]:
    if not isinstance(snapshot, dict) or snapshot.get("schema_version") != 1:
        raise CatalogueValidationError("Unsupported snapshot schema")
    source = snapshot.get("source")
    if not isinstance(source, dict):
        raise CatalogueValidationError("Snapshot source metadata is missing")
    for field in ("repository", "commit", "retrieved_at", "license", "source_url"):
        if not isinstance(source.get(field), str) or not source[field].strip():
            raise CatalogueValidationError(f"source.{field} is required")
    if source["repository"] != REPOSITORY or source["license"] != "MIT":
        raise CatalogueValidationError("Snapshot source or license does not match the approved source")
    counts = validate_games(snapshot.get("games"))
    if source.get("status_counts") != counts:
        raise CatalogueValidationError("Snapshot status_counts do not match game records")
    return snapshot, counts


def fetch_json(url: str, accept: str) -> object:
    request = Request(url, headers={
        "User-Agent": "NexaOS-AntiCheatCatalogue/1.0",
        "Accept": accept,
    })
    with urlopen(request, timeout=30) as response:
        payload = response.read(MAX_DOWNLOAD_BYTES + 1)
    if len(payload) > MAX_DOWNLOAD_BYTES:
        raise CatalogueValidationError(f"Upstream response exceeded {MAX_DOWNLOAD_BYTES} bytes")
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CatalogueValidationError(f"Upstream response was not valid UTF-8 JSON: {error}") from error


def refresh_snapshot() -> dict:
    games = fetch_json(GAMES_URL, "application/json")
    counts = validate_games(games)
    commits = fetch_json(COMMITS_URL, "application/vnd.github+json")
    if not isinstance(commits, list) or not commits or not isinstance(commits[0], dict):
        raise CatalogueValidationError("Could not determine the upstream games.json commit")
    commit_sha = commits[0].get("sha")
    if not isinstance(commit_sha, str) or len(commit_sha) != 40:
        raise CatalogueValidationError("Upstream commit did not contain a full SHA-1 identifier")
    return {
        "schema_version": 1,
        "source": {
            "project": "Are We Anti-Cheat Yet?",
            "repository": REPOSITORY,
            "file": "games.json",
            "commit": commit_sha,
            "commit_url": f"https://github.com/{REPOSITORY}/commit/{commit_sha}",
            "source_url": f"https://github.com/{REPOSITORY}/blob/{BRANCH}/games.json",
            "license": "MIT",
            "license_url": f"https://github.com/{REPOSITORY}/blob/{BRANCH}/LICENSE",
            "retrieved_at": datetime.now(timezone.utc).date().isoformat(),
            "attribution": "Game information and updates are community-maintained by Are We Anti-Cheat Yet? contributors.",
            "status_counts": counts,
        },
        "games": games,
    }


def write_atomically(path: Path, snapshot: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            json.dump(snapshot, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--refresh", action="store_true",
                      help="download upstream games.json and atomically replace the snapshot")
    mode.add_argument("--check", action="store_true",
                      help="validate the existing snapshot without network access (default)")
    parser.add_argument("--snapshot", type=Path, default=DEFAULT_SNAPSHOT)
    args = parser.parse_args()
    try:
        if args.refresh:
            snapshot = refresh_snapshot()
            validate_snapshot(snapshot)
            write_atomically(args.snapshot, snapshot)
            print(f"Refreshed {len(snapshot['games'])} games from upstream commit {snapshot['source']['commit']}")
        else:
            with args.snapshot.open("r", encoding="utf-8") as stream:
                snapshot = json.load(stream)
            snapshot, counts = validate_snapshot(snapshot)
            print(f"Validated {len(snapshot['games'])} games from upstream commit {snapshot['source']['commit']}; statuses: {counts}")
    except (OSError, CatalogueValidationError, json.JSONDecodeError) as error:
        print(f"anti-cheat catalogue validation failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
