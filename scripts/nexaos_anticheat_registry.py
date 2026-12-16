#!/usr/bin/env python3
"""Evidence-backed, read-only anti-cheat research registry for NexaCompat."""
from __future__ import annotations
import argparse
import json
import re
from pathlib import Path
from typing import Any

DEFAULT_REGISTRY = Path("/usr/share/nexaos/anti-cheat-vendors.json")
REVIEW_STATES = {"primary_source_reviewed", "community_discovery_only"}
SUPPORT_STATES = {
    "publisher_opt_in_per_game_build",
    "initial_vendor_beta_pilot",
    "per_title_manual_configuration",
    "not_separately_documented_in_reviewed_proton_guidance",
    "no_vendor_supported_linux_path_documented",
    "vendor_documentation_says_windows_10_11_only",
    "vendor_documentation_requires_native_windows",
    "developer_states_full_feature_set_does_not_work_under_wine",
}

class RegistryError(ValueError):
    """Raised for invalid or incomplete registry evidence."""

def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RegistryError(f"{where} must be non-empty text")
    return value.strip()

def _https(value: Any, where: str) -> str:
    value = _text(value, where)
    if not value.startswith("https://"):
        raise RegistryError(f"{where} must be HTTPS")
    return value

def validate_registry(raw: Any) -> dict[str, Any]:
    """Validate schema, complete source-label coverage and evidence gates."""
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        raise RegistryError("Unsupported registry schema")
    source = raw.get("source")
    if not isinstance(source, dict):
        raise RegistryError("source metadata is missing")
    for key in ("project", "repository", "commit", "retrieved_at", "license"):
        _text(source.get(key), f"source.{key}")
    _https(source.get("source_url"), "source.source_url")
    for key in ("tracked_games", "distinct_source_labels"):
        if not isinstance(source.get(key), int) or source[key] < 1:
            raise RegistryError(f"source.{key} must be a positive integer")
    _text(raw.get("reviewed_at"), "reviewed_at")
    methodology = raw.get("methodology")
    if not isinstance(methodology, list) or not methodology or any(not isinstance(x, str) or not x.strip() for x in methodology):
        raise RegistryError("methodology must be a non-empty string array")

    systems = raw.get("systems")
    if not isinstance(systems, list) or not systems:
        raise RegistryError("systems must be a non-empty array")
    system_ids: set[str] = set()
    mode_ids: set[str] = set()
    source_labels: set[str] = set()
    for index, system in enumerate(systems):
        where = f"systems[{index}]"
        if not isinstance(system, dict):
            raise RegistryError(f"{where} must be an object")
        sid = _text(system.get("id"), f"{where}.id")
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", sid) or sid in system_ids:
            raise RegistryError(f"{where}.id is invalid or duplicated")
        system_ids.add(sid)
        _text(system.get("name"), f"{where}.name")
        _text(system.get("operator"), f"{where}.operator")
        review = _text(system.get("review_state"), f"{where}.review_state")
        if review not in REVIEW_STATES:
            raise RegistryError(f"{where}.review_state is unknown")
        labels = system.get("community_labels")
        if not isinstance(labels, list):
            raise RegistryError(f"{where}.community_labels must be an array")
        label_sum = 0
        for n, entry in enumerate(labels):
            if not isinstance(entry, dict):
                raise RegistryError(f"{where}.community_labels[{n}] must be an object")
            label = _text(entry.get("label"), f"{where}.community_labels[{n}].label")
            count = entry.get("game_record_count")
            if not isinstance(count, int) or count < 0 or label in source_labels:
                raise RegistryError(f"invalid or duplicate source label: {label}")
            source_labels.add(label)
            label_sum += count
        if system.get("community_record_occurrences") != label_sum:
            raise RegistryError(f"{where}.community_record_occurrences does not match labels")
        modes = system.get("modes")
        if not isinstance(modes, list):
            raise RegistryError(f"{where}.modes must be an array")
        if review == "primary_source_reviewed" and not modes:
            raise RegistryError(f"{where} is reviewed but has no documented mode")
        if review == "community_discovery_only" and modes:
            raise RegistryError(f"{where} cannot have modes before primary-source review")
        for m, mode in enumerate(modes):
            mw = f"{where}.modes[{m}]"
            if not isinstance(mode, dict):
                raise RegistryError(f"{mw} must be an object")
            mid = _text(mode.get("id"), f"{mw}.id")
            if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", mid) or mid in mode_ids:
                raise RegistryError(f"{mw}.id is invalid or duplicated")
            mode_ids.add(mid)
            for key in ("name", "protection_model", "nexacompat_strategy"):
                _text(mode.get(key), f"{mw}.{key}")
            support = _text(mode.get("linux_support"), f"{mw}.linux_support")
            if support not in SUPPORT_STATES:
                raise RegistryError(f"{mw}.linux_support is unknown")
            if mode.get("publisher_enablement_required") is not True:
                raise RegistryError(f"{mw} must require exact publisher enablement")
            requirements = mode.get("host_requirements")
            if not isinstance(requirements, list) or any(not isinstance(x, str) or not x.strip() for x in requirements):
                raise RegistryError(f"{mw}.host_requirements is invalid")
            evidence = mode.get("evidence")
            if not isinstance(evidence, list) or not evidence:
                raise RegistryError(f"{mw} requires primary-source evidence")
            for e, item in enumerate(evidence):
                ew = f"{mw}.evidence[{e}]"
                if not isinstance(item, dict):
                    raise RegistryError(f"{ew} must be an object")
                if _text(item.get("authority"), f"{ew}.authority") not in {"vendor", "platform", "developer_statement"}:
                    raise RegistryError(f"{ew}.authority is unknown")
                _text(item.get("title"), f"{ew}.title")
                _https(item.get("url"), f"{ew}.url")
    if len(source_labels) != source["distinct_source_labels"]:
        raise RegistryError(f"source-label coverage mismatch: expected {source['distinct_source_labels']}, found {len(source_labels)}")
    return raw

def load_registry(path: Path = DEFAULT_REGISTRY) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise RegistryError(f"Registry not found: {path}") from error
    except (OSError, json.JSONDecodeError) as error:
        raise RegistryError(f"Cannot read registry: {error}") from error
    return validate_registry(raw)

def find_systems(registry: dict[str, Any], query: str = "") -> list[dict[str, Any]]:
    needle = query.strip().casefold()
    if not needle:
        return list(registry["systems"])
    return [s for s in registry["systems"] if any(needle in x.casefold() for x in (
        s["id"], s["name"], s["operator"], *(item["label"] for item in s["community_labels"])
    ))]

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    parser.add_argument("--query", default="")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        data = load_registry(args.registry)
    except RegistryError as error:
        parser.error(str(error))
    systems = find_systems(data, args.query)
    if args.query and not systems:
        print(f"No anti-cheat match: {args.query}")
        return 2
    if args.json:
        output = dict(data)
        output["systems"] = systems
        output["launch_authorized"] = False
        print(json.dumps(output, indent=2, sort_keys=True))
        return 0
    reviewed = sum(s["review_state"] == "primary_source_reviewed" for s in data["systems"])
    print(f"NexaCompat research: {len(data['systems'])} systems; {data['source']['distinct_source_labels']} labels across {data['source']['tracked_games']} games; {reviewed} primary-source profiles.")
    for system in systems:
        print(f"[{system['review_state']}] {system['name']} — {len(system['modes'])} reviewed mode(s)")
        for mode in system["modes"]:
            print(f"  {mode['name']}: {mode['linux_support']}")
    print("Research only; no anti-cheat is changed, bypassed or launched.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
