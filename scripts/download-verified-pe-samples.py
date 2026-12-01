#!/usr/bin/env python3
"""Download and verify the pinned NexaOS real-world PE test corpus.

Only extracts named PE files as data. No downloaded executable is launched.
"""
from __future__ import annotations

import hashlib
import io
from pathlib import Path
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
import urllib.request
import zipfile

ROOT = Path("target/real-world-pe")
MAX_DOWNLOAD = 100 * 1024 * 1024
MAX_MEMBER = 100 * 1024 * 1024
MAX_DOWNLOAD_ATTEMPTS = 4
RETRYABLE_HTTP_STATUS = {408, 425, 429, 500, 502, 503, 504, 618}

SAMPLES = (
    {
        "name": "ripgrep.exe",
        "url": "https://github.com/BurntSushi/ripgrep/releases/download/15.2.0/ripgrep-15.2.0-x86_64-pc-windows-msvc.zip",
        "archive_sha256": "71b2fef860abe467217a538ff31de02f5258807c0129f771846f87bd029aafc5",
        "member": "rg.exe",
        "sha256": "14231169855EC5205CF5A1B6F1DB358FF4AED4247C86B69CE8AAE647C77F6680",
    },
    {
        "name": "bat.exe",
        "url": "https://github.com/sharkdp/bat/releases/download/v0.26.1/bat-v0.26.1-x86_64-pc-windows-msvc.zip",
        "archive_sha256": "0f729b4b6f5f28d395c641eacc2e9ff68d0096b85aa0eec344aa62425144b69b",
        "member": "bat.exe",
        "sha256": "9EA9F7AB1C27AA5C9390E91543F9F47C6BD17BC53F3E30AC9DB762F28F55C4FD",
    },
    {
        "name": "jq.exe",
        "url": "https://github.com/jqlang/jq/releases/download/jq-1.8.2/jq-windows-amd64.exe",
        "sha256": "A6FC67FEDAF9128A3309A1E2EBB8B986AECCF70122EE46D2CB4849E423F0C627",
    },
    {
        "name": "sqlite3.dll",
        "url": "https://www.sqlite.org/2026/sqlite-dll-win-x64-3540100.zip",
        "archive_sha3_256": "c2d09c8babb9399277055c057c97a53f1ffd7c5f11d0c1f2118ffdfa39f2daa4",
        "member": "sqlite3.dll",
        "sha256": "4B59D3CDED9DC1608544160F3B4B10AC974C6AC0D6FFC23064E5F4C8DBD05AEA",
    },
)


def digest(data: bytes, algorithm: str) -> str:
    return hashlib.new(algorithm, data).hexdigest()


def _cache_busted_release_url(url: str, attempt: int) -> str:
    """Bypass stale cached GitHub release redirects when signed URLs expire."""
    parts = urlsplit(url)
    if parts.hostname != "github.com":
        return url
    query = parse_qsl(parts.query, keep_blank_values=True)
    query.append(("nexa_cache_bust", f"{time.time_ns()}-{attempt}"))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def download(url: str) -> bytes:
    last_error: Exception | None = None
    for attempt in range(1, MAX_DOWNLOAD_ATTEMPTS + 1):
        request_url = url if attempt == 1 else _cache_busted_release_url(url, attempt)
        request = urllib.request.Request(
            request_url,
            headers={
                "User-Agent": "NexaOS-PE-corpus-validation/1.0",
                "Cache-Control": "no-cache",
                "Pragma": "no-cache",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=45) as response:
                data = response.read(MAX_DOWNLOAD + 1)
            if len(data) > MAX_DOWNLOAD:
                raise ValueError(f"download exceeds {MAX_DOWNLOAD} bytes: {url}")
            if attempt > 1:
                print(f"Recovered {urlsplit(url).hostname} download on attempt {attempt}")
            return data
        except HTTPError as error:
            if error.code not in RETRYABLE_HTTP_STATUS or attempt == MAX_DOWNLOAD_ATTEMPTS:
                raise
            last_error = error
            error_label = f"HTTP {error.code}"
        except (URLError, TimeoutError) as error:
            if attempt == MAX_DOWNLOAD_ATTEMPTS:
                raise
            last_error = error
            error_label = type(error).__name__

        delay = min(2 ** (attempt - 1), 8)
        print(
            f"Transient {error_label} downloading {urlsplit(url).hostname}; "
            f"retry {attempt + 1}/{MAX_DOWNLOAD_ATTEMPTS} in {delay}s"
        )
        time.sleep(delay)

    raise RuntimeError("download retries exhausted") from last_error


def extract_exact_member(archive: bytes, wanted_name: str) -> bytes:
    with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
        matches = [
            info for info in zipped.infolist()
            if not info.is_dir() and Path(info.filename).name.lower() == wanted_name.lower()
        ]
        if len(matches) != 1:
            raise ValueError(
                f"expected exactly one {wanted_name} member, found {len(matches)}"
            )
        info = matches[0]
        if info.file_size > MAX_MEMBER:
            raise ValueError(f"archive member too large: {info.filename}")
        if info.file_size > max(info.compress_size, 1) * 200:
            raise ValueError(f"archive member compression ratio is excessive: {info.filename}")
        return zipped.read(info)


def main() -> None:
    ROOT.mkdir(parents=True, exist_ok=True)
    manifest = []
    for sample in SAMPLES:
        print(f"Downloading {sample['name']} from its pinned upstream release...")
        payload = download(sample["url"])

        if "archive_sha256" in sample:
            actual = digest(payload, "sha256")
            if actual.lower() != sample["archive_sha256"].lower():
                raise ValueError(f"{sample['name']}: archive SHA-256 mismatch: {actual}")
            payload = extract_exact_member(payload, sample["member"])
        elif "archive_sha3_256" in sample:
            actual = digest(payload, "sha3_256")
            if actual.lower() != sample["archive_sha3_256"].lower():
                raise ValueError(f"{sample['name']}: archive SHA3-256 mismatch: {actual}")
            payload = extract_exact_member(payload, sample["member"])

        actual_binary = digest(payload, "sha256")
        if actual_binary.lower() != sample["sha256"].lower():
            raise ValueError(f"{sample['name']}: binary SHA-256 mismatch: {actual_binary}")

        destination = ROOT / sample["name"]
        destination.write_bytes(payload)
        manifest.append(
            f"{sample['name']} {len(payload)} bytes SHA256 {actual_binary.upper()}"
        )
        print(f"Verified {sample['name']}: {len(payload)} bytes SHA256 {actual_binary.upper()}")

    (ROOT / "SHA256SUMS.txt").write_text("\n".join(manifest) + "\n", encoding="utf-8")
    print(f"Verified {len(SAMPLES)} files. PE files were not executed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"PE corpus download/verification failed: {error}", file=sys.stderr)
        raise SystemExit(1)
