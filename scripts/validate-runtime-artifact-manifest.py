#!/usr/bin/env python3
"""Verify the compatibility artifact manifest against fetchers and runtime code.

This is a repository/CI consistency check. It performs no downloads and makes
no changes to the host or repository. Debian repository packages are validated
as package-policy entries; only immutable upstream assets carry fixed SHA-256s.
"""
from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "config" / "nexaos-runtime-artifact-manifest.json"
RUNTIME_MANAGER = ROOT / "desktop" / "nexaos-welcome" / "nexaos_runtime_manager.py"


class ManifestError(RuntimeError):
    """The runtime manifest and implementation sources disagree."""


def reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ManifestError(message)


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        raise ManifestError(f"could not read {path.relative_to(ROOT)}: {error}") from error


def shell_assignment(source: str, name: str) -> str:
    match = re.search(
        rf"(?m)^\s*{re.escape(name)}=\"([^\"]*)\"\s*$",
        source,
    )
    if not match:
        raise ManifestError(f"missing shell assignment {name}")
    return match.group(1)


def target_case_block(source: str, target: str) -> str:
    match = re.search(
        rf"(?ms)^    {re.escape(target)}\)\s*\n(.*?)(?=^    (?:[a-z][a-z0-9-]*|\*)\))",
        source,
    )
    if not match:
        raise ManifestError(f"missing UMU fetch target block: {target}")
    return match.group(1)


def python_assignments(path: Path) -> dict[str, Any]:
    try:
        tree = ast.parse(read_text(path), filename=str(path))
    except SyntaxError as error:
        raise ManifestError(f"could not parse {path.relative_to(ROOT)}: {error}") from error

    values: dict[str, Any] = {}
    for statement in tree.body:
        if not isinstance(statement, ast.Assign):
            continue
        for target in statement.targets:
            if isinstance(target, ast.Name):
                try:
                    values[target.id] = ast.literal_eval(statement.value)
                except (ValueError, TypeError):
                    continue
    return values


def path_constant(source: str, name: str) -> str:
    match = re.search(
        rf"(?m)^{re.escape(name)}\s*=\s*Path\(\"([^\"]+)\"\)\s*$",
        source,
    )
    if not match:
        raise ManifestError(f"missing Python path constant {name}")
    return match.group(1)


def validate_manifest() -> list[str]:
    try:
        manifest = json.loads(
            read_text(MANIFEST_PATH),
            object_pairs_hook=reject_duplicate_json_keys,
        )
    except json.JSONDecodeError as error:
        raise ManifestError(f"invalid JSON in manifest: {error}") from error

    require(isinstance(manifest, dict), "manifest root must be an object")
    require(manifest.get("schema_version") == 1, "unsupported manifest schema_version")
    artifacts = manifest.get("artifacts")
    require(isinstance(artifacts, list), "manifest artifacts must be a list")
    by_id: dict[str, dict[str, Any]] = {}
    for item in artifacts:
        require(isinstance(item, dict), "each artifact entry must be an object")
        artifact_id = item.get("id")
        require(isinstance(artifact_id, str) and artifact_id, "artifact id is required")
        require(artifact_id not in by_id, f"duplicate artifact id: {artifact_id}")
        by_id[artifact_id] = item
        if "sha256" in item:
            digest = item["sha256"]
            require(
                isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) is not None,
                f"{artifact_id}: SHA-256 must contain exactly 64 lowercase hex characters",
            )
        if "size_bytes" in item:
            require(
                isinstance(item["size_bytes"], int) and item["size_bytes"] > 0,
                f"{artifact_id}: size_bytes must be a positive integer",
            )
        require(
            isinstance(item.get("url"), str) and item["url"].startswith("https://"),
            f"{artifact_id}: upstream URL must use HTTPS",
        )

    manager_source = read_text(RUNTIME_MANAGER)
    manager = python_assignments(RUNTIME_MANAGER)
    wine_mono = by_id["wine-mono-production"]
    vkd3d = by_id["vkd3d-proton-production"]
    umu_debian = by_id["umu-launcher-debian-13"]
    umu_ubuntu = by_id["umu-launcher-ubuntu-noble"]
    proton = by_id["umu-proton-ci-fixture"]
    steamrt = by_id["steam-linux-runtime-4-ci-fixture"]

    mono_script = read_text(ROOT / "scripts" / "fetch-wine-mono-runtime.sh")
    require(shell_assignment(mono_script, "DOWNLOAD_URL") == wine_mono["url"],
            "Wine Mono download URL differs from manifest")
    require(shell_assignment(mono_script, "EXPECTED_SHA256") == wine_mono["sha256"],
            "Wine Mono SHA-256 differs from manifest")
    require(int(shell_assignment(mono_script, "EXPECTED_SIZE")) == wine_mono["size_bytes"],
            "Wine Mono size differs from manifest")
    require(shell_assignment(mono_script, "DESTINATION_FILE").endswith(wine_mono["filename"]),
            "Wine Mono filename differs from manifest")
    require(manager.get("WINE_MONO_VERSION") == wine_mono["version"],
            "runtime manager Wine Mono version differs from manifest")
    require(manager.get("WINE_MONO_SHA256") == wine_mono["sha256"],
            "runtime manager Wine Mono SHA-256 differs from manifest")
    require(manager.get("WINE_MONO_SIZE") == wine_mono["size_bytes"],
            "runtime manager Wine Mono size differs from manifest")
    require(path_constant(manager_source, "WINE_MONO_PATH").endswith(wine_mono["filename"]),
            "runtime manager Wine Mono path differs from manifest")

    vkd3d_script = read_text(ROOT / "scripts" / "fetch-vkd3d-proton-runtime.sh")
    require(shell_assignment(vkd3d_script, "VERSION") == vkd3d["version"],
            "VKD3D-Proton version differs from manifest")
    require(shell_assignment(vkd3d_script, "EXPECTED_SHA256") == vkd3d["sha256"],
            "VKD3D-Proton SHA-256 differs from manifest")
    require(int(shell_assignment(vkd3d_script, "EXPECTED_SIZE")) == vkd3d["size_bytes"],
            "VKD3D-Proton size differs from manifest")
    require(shell_assignment(vkd3d_script, "RUNTIME_NAME") == "vkd3d-proton-$VERSION",
            "VKD3D-Proton archive root name differs from manifest")
    require(
        "releases/download/v$VERSION/$RUNTIME_NAME.tar.zst" in vkd3d_script
        and vkd3d_script.startswith("#!/usr/bin/env bash"),
        "VKD3D-Proton download URL template differs from manifest",
    )
    require(
        vkd3d["url"].endswith(f"/v{vkd3d['version']}/{vkd3d['filename']}"),
        "VKD3D-Proton manifest URL does not match its pinned version and filename",
    )
    require(manager.get("VKD3D_PROTON_VERSION") == vkd3d["version"],
            "runtime manager VKD3D-Proton version differs from manifest")

    umu_script = read_text(ROOT / "scripts" / "fetch-umu-runtime.sh")
    for target, artifact in (("debian-13", umu_debian), ("ubuntu-noble", umu_ubuntu)):
        block = target_case_block(umu_script, target)
        require(shell_assignment(block, "PACKAGE_NAME") == artifact["filename"],
                f"UMU {target} filename differs from manifest")
        require(shell_assignment(block, "EXPECTED_SHA256") == artifact["sha256"],
                f"UMU {target} SHA-256 differs from manifest")
        release_version = artifact["version"].rsplit("-", 1)[0]
        require(f"releases/download/{release_version}/$PACKAGE_NAME" in umu_script,
                f"UMU {target} release URL differs from manifest")
        require(artifact["version"] in umu_script,
                f"UMU {target} package version is not verified in the fetcher")
    require(manager.get("UMU_PACKAGE_VERSION") == umu_debian["version"],
            "runtime manager UMU version differs from manifest")

    umu_test = read_text(ROOT / "scripts" / "fetch-umu-proton-test-runtimes.sh")
    for field, variable in (
        ("version", "PROTON_BUILD"),
        ("filename", "PROTON_ARCHIVE"),
        ("sha256", "PROTON_SHA256"),
    ):
        require(shell_assignment(umu_test, variable) == proton[field],
                f"UMU Proton CI fixture {variable} differs from manifest")
    require(
        shell_assignment(umu_test, "PROTON_URL")
        == "https://github.com/Open-Wine-Components/umu-proton/releases/download/UMU-Proton-11.0-2e/${PROTON_ARCHIVE}",
        "UMU Proton URL template differs from manifest policy",
    )
    expected_proton_url = (
        "https://github.com/Open-Wine-Components/umu-proton/releases/download/"
        f"{proton['version']}/{proton['filename']}"
    )
    require(expected_proton_url == proton["url"],
            "UMU Proton URL does not match its pinned version and filename")

    for field, variable in (
        ("version", "STEAMRT_BUILD_ID"),
        ("filename", "STEAMRT_ARCHIVE"),
        ("sha256", "STEAMRT_SHA256"),
    ):
        require(shell_assignment(umu_test, variable) == steamrt[field],
                f"Steam Linux Runtime CI fixture {variable} differs from manifest")
    require(
        shell_assignment(umu_test, "STEAMRT_URL")
        == "https://repo.steampowered.com/steamrt4/images/${STEAMRT_BUILD_ID}/${STEAMRT_ARCHIVE}",
        "Steam Linux Runtime URL template differs from manifest policy",
    )
    expected_steamrt_url = (
        "https://repo.steampowered.com/steamrt4/images/"
        f"{steamrt['version']}/{steamrt['filename']}"
    )
    require(expected_steamrt_url == steamrt["url"],
            "Steam Linux Runtime URL does not match its pinned build and filename")

    required_packages = manager.get("REQUIRED_PACKAGES")
    require(isinstance(required_packages, tuple),
            "runtime manager REQUIRED_PACKAGES is not a tuple")
    baseline_packages = manifest.get("production_baseline", {}).get("packages", {})
    for group in ("wine", "dxvk", "vulkan"):
        names = baseline_packages.get(group, [])
        require(
            isinstance(names, list) and all(name in required_packages for name in names),
            f"production baseline {group} packages do not match REQUIRED_PACKAGES",
        )

    candidate = manifest.get("candidate_stacks", {}).get("wine11_forky_dxvk32_ci", {})
    workflow = read_text(ROOT / ".github" / "workflows" / "windows-compatibility.yml")
    jobs = re.search(
        r"(?ms)^  wine-11-full-smoke:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)",
        workflow,
    )
    require(jobs is not None, "Wine 11 full candidate CI job is missing")
    job = jobs.group(1)
    require("container: debian:forky-slim" in job,
            "Wine 11 candidate no longer runs on the manifest's Forky suite")
    expected_package_pins = {
        "wine": candidate["packages"]["wine"],
        "dxvk": candidate["packages"]["dxvk"],
        "dxvk-wine32:i386": candidate["packages"]["dxvk_wine32_i386"],
        "dxvk-wine64:amd64": candidate["packages"]["dxvk_wine64_amd64"],
        "mesa-vulkan-drivers": candidate["packages"]["mesa_vulkan_drivers"],
        "mesa-vulkan-drivers:i386": candidate["packages"]["mesa_vulkan_drivers_i386"],
        "libvulkan1": candidate["packages"]["libvulkan1"],
        "libvulkan1:i386": candidate["packages"]["libvulkan1_i386"],
        "vulkan-tools": candidate["packages"]["vulkan_tools"],
    }
    for package, version in expected_package_pins.items():
        require(f"{package}={version}" in job,
                f"Wine 11 candidate package pin differs from manifest: {package}")

    production_umu = manifest.get("runtime_policy", {}).get("production_umu_proton", {})
    require(production_umu.get("manager") == "UMU",
            "production Proton manager must remain UMU")
    require(production_umu.get("pinned_in_production") is False,
            "do not claim UMU-managed production Proton is pinned")
    require(production_umu.get("actual_runtime_identity_required") is True,
            "production UMU Proton runtime identity must be recorded")

    return [
        "Wine Mono, VKD3D-Proton, UMU packages and test-only Proton/Steam Runtime pins match their fetchers",
        "Debian package-managed baseline and Wine 11/Forky candidate identities are represented separately",
        "Production UMU-managed Proton is correctly marked as runtime-managed, not pinned",
    ]


def main() -> int:
    try:
        results = validate_manifest()
    except (ManifestError, KeyError, TypeError, ValueError) as error:
        print(f"FAIL: runtime artifact manifest validation: {error}", file=sys.stderr)
        return 1
    for result in results:
        print(f"PASS: {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
