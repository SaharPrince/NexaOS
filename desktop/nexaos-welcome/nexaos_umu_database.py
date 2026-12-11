#!/usr/bin/env python3
"""Read-only, pinned UMU game metadata lookup for NexaCompat.

Only CSV metadata is consumed. No upstream Python fix modules or installer
recipes are downloaded, imported, or executed by this module.
"""
from __future__ import annotations

import csv
import io
import os
import re
import stat
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

DATASET_REVISION = "8c0ebce8531110dfd06720d1f20214a41df66a8a"
DATASET_UPDATED = "2026-10-25"
DATASET_URL = (
    "https://raw.githubusercontent.com/Open-Wine-Components/"
    f"umu-database/{DATASET_REVISION}/umu-database.csv"
)
DATASET_LICENSE = "GPL-3.0"
MAX_DATASET_BYTES = 1024 * 1024
MAX_DATASET_ROWS = 10_000
CACHE_MAX_AGE_SECONDS = 24 * 60 * 60
DOWNLOAD_TIMEOUT_SECONDS = 8.0
_CACHE_DIRECTORY_NAME = "nexaos-umu"
_REQUIRED_COLUMNS = ("TITLE", "STORE", "CODENAME", "UMU_ID")
_UMU_ID_RE = re.compile(r"^umu-[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_CODENAME_RE = re.compile(r"^(?:none|[A-Za-z0-9][A-Za-z0-9._-]{0,127})$")
_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
_URL_HOST = "raw.githubusercontent.com"

SUPPORTED_UMU_STORES = (
    "amazon", "battlenet", "ea", "egs", "gog", "humble",
    "itchio", "none", "steam", "ubisoft", "umu", "zoomplatform",
)


class UmuGameDatabaseError(RuntimeError):
    """The pinned upstream UMU metadata snapshot could not be trusted or read."""


@dataclass(frozen=True)
class UmuGameEntry:
    title: str
    store: str
    codename: str
    umu_id: str
    acronym: str = ""
    note: str = ""


@dataclass(frozen=True)
class UmuGameDatabaseSnapshot:
    revision: str
    updated: str
    entries: tuple[UmuGameEntry, ...]
    source: str
    stale: bool = False

    def find_exact(self, title: str, store: str) -> tuple[UmuGameEntry, ...]:
        wanted_title = normalize_game_title(title)
        wanted_store = store.casefold() if isinstance(store, str) else ""
        if not wanted_title or wanted_store not in SUPPORTED_UMU_STORES:
            return ()
        matches = [
            item for item in self.entries
            if item.store == wanted_store
            and normalize_game_title(item.title) == wanted_title
        ]
        return tuple(sorted(
            matches,
            key=lambda item: (item.umu_id.casefold(), item.codename.casefold(), item.note.casefold()),
        ))


def normalize_game_title(value: str) -> str:
    if not isinstance(value, str):
        return ""
    without_symbols = "".join(
        character for character in value
        if not unicodedata.category(character).startswith("S")
    )
    normalized = unicodedata.normalize("NFKC", without_symbols).casefold()
    return "".join(character for character in normalized if character.isalnum())


def validate_umu_game_selection(
    game_id: str | None, store: str | None
) -> tuple[str | None, str | None]:
    if game_id is None and store is None:
        return None, None
    if (
        not isinstance(game_id, str)
        or not _UMU_ID_RE.fullmatch(game_id)
        or not isinstance(store, str)
        or store not in SUPPORTED_UMU_STORES
    ):
        raise ValueError("The selected UMU game ID or store is invalid.")
    return game_id, store


def validate_umu_game_profile(
    game_id: str | None,
    store: str | None,
    codename: str | None,
    revision: str | None,
) -> tuple[str | None, str | None, str | None, str | None]:
    values = (game_id, store, codename, revision)
    if all(value is None for value in values):
        return None, None, None, None
    validate_umu_game_selection(game_id, store)
    if not isinstance(codename, str) or not _CODENAME_RE.fullmatch(codename):
        raise ValueError("The selected UMU game codename is invalid.")
    if not isinstance(revision, str) or not _REVISION_RE.fullmatch(revision):
        raise ValueError("The selected UMU database revision is invalid.")
    return game_id, store, codename, revision


def _clean_column(value: object, *, maximum: int, required: bool = False) -> str:
    if not isinstance(value, str):
        value = ""
    result = " ".join(value.split())
    if len(result) > maximum:
        raise UmuGameDatabaseError("The UMU game database contains an oversized field.")
    if required and not result:
        raise UmuGameDatabaseError("The UMU game database contains an empty required field.")
    if any(not character.isprintable() for character in result):
        raise UmuGameDatabaseError("The UMU game database contains control characters.")
    return result


def parse_umu_game_database(payload: bytes) -> tuple[UmuGameEntry, ...]:
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_DATASET_BYTES:
        raise UmuGameDatabaseError("The UMU game database is empty or exceeds its size limit.")
    try:
        reader = csv.DictReader(io.StringIO(payload.decode("utf-8-sig"), newline=""))
    except (UnicodeDecodeError, csv.Error) as error:
        raise UmuGameDatabaseError("The UMU game database is not valid UTF-8 CSV.") from error
    if (
        not reader.fieldnames
        or len(reader.fieldnames) != len(set(reader.fieldnames))
        or not set(_REQUIRED_COLUMNS).issubset(reader.fieldnames)
    ):
        raise UmuGameDatabaseError("The UMU game database does not have its required columns.")

    entries: list[UmuGameEntry] = []
    try:
        for row in reader:
            if len(entries) >= MAX_DATASET_ROWS or None in row:
                raise UmuGameDatabaseError("The UMU game database contains too many or malformed rows.")
            title = _clean_column(row.get("TITLE"), maximum=200, required=True)
            store = _clean_column(row.get("STORE"), maximum=32, required=True).casefold()
            codename = _clean_column(row.get("CODENAME"), maximum=128) or "none"
            umu_id = _clean_column(row.get("UMU_ID"), maximum=68, required=True)
            acronym = _clean_column(row.get("COMMON ACRONYM (Optional)"), maximum=64)
            note = _clean_column(row.get("NOTE (Optional)"), maximum=512)
            if store not in SUPPORTED_UMU_STORES:
                raise UmuGameDatabaseError("The UMU game database contains an unknown store identifier.")
            if not _CODENAME_RE.fullmatch(codename) or not _UMU_ID_RE.fullmatch(umu_id):
                raise UmuGameDatabaseError("The UMU game database contains an invalid game identifier.")
            entries.append(UmuGameEntry(title, store, codename, umu_id, acronym, note))
    except csv.Error as error:
        raise UmuGameDatabaseError("The UMU game database contains malformed CSV.") from error
    if not entries:
        raise UmuGameDatabaseError("The UMU game database contains no usable records.")
    return tuple(entries)


class UmuGameDatabaseClient:
    """Fetch and privately cache one immutable upstream CSV revision."""

    def __init__(
        self,
        *,
        cache_path: Path | str | None = None,
        opener: Callable = urllib.request.urlopen,
        clock: Callable[[], float] = time.time,
        timeout_seconds: float = 8.0,
        cache_max_age_seconds: int = 24 * 60 * 60,
    ) -> None:
        if timeout_seconds <= 0 or cache_max_age_seconds < 0:
            raise ValueError("UMU database timeout and cache age must be non-negative.")
        self._custom_cache_path = cache_path is not None
        if cache_path is None:
            cache_path = Path.home().resolve(strict=True) / ".cache" / _CACHE_DIRECTORY_NAME / "umu-database.csv"
        self.cache_path = Path(cache_path).expanduser()
        self._opener = opener
        self._clock = clock
        self.timeout_seconds = timeout_seconds
        self.cache_max_age_seconds = cache_max_age_seconds

    def _ensure_cache_directory(self) -> Path:
        parent = self.cache_path.parent
        try:
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            resolved = parent.resolve(strict=True)
            info = resolved.lstat()
        except OSError as error:
            raise UmuGameDatabaseError("The private UMU database cache directory is unavailable.") from error
        if (
            resolved != parent.absolute()
            or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise UmuGameDatabaseError("The UMU database cache directory is not private and user-owned.")
        if not self._custom_cache_path:
            try:
                resolved.relative_to(Path.home().resolve(strict=True))
            except ValueError as error:
                raise UmuGameDatabaseError("The UMU database cache resolves outside the user's home.") from error
        return resolved

    def _read_cache(self) -> tuple[bytes, float] | None:
        path = self._ensure_cache_directory() / self.cache_path.name
        try:
            descriptor = os.open(
                path,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            )
        except FileNotFoundError:
            return None
        except OSError as error:
            raise UmuGameDatabaseError("The UMU database cache could not be opened safely.") from error
        try:
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
                or info.st_size <= 0
                or info.st_size > MAX_DATASET_BYTES
            ):
                raise UmuGameDatabaseError("The UMU database cache has unsafe metadata.")
            chunks: list[bytes] = []
            remaining = MAX_DATASET_BYTES + 1
            while remaining:
                chunk = os.read(descriptor, min(64 * 1024, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            payload = b"".join(chunks)
            if len(payload) != info.st_size or len(payload) > MAX_DATASET_BYTES:
                raise UmuGameDatabaseError("The UMU database cache changed while being read.")
            return payload, info.st_mtime
        finally:
            os.close(descriptor)

    def _write_cache(self, payload: bytes) -> None:
        parent = self._ensure_cache_directory()
        descriptor = -1
        temporary: Path | None = None
        try:
            descriptor, name = tempfile.mkstemp(prefix=".umu-database.", suffix=".tmp", dir=parent)
            temporary = Path(name)
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                descriptor = -1
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, parent / self.cache_path.name)
            directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError as error:
            raise UmuGameDatabaseError("The UMU game database could not be cached securely.") from error
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary is not None:
                try:
                    temporary.unlink()
                except FileNotFoundError:
                    pass
                except OSError:
                    pass

    def _download(self) -> bytes:
        request = urllib.request.Request(
            DATASET_URL,
            headers={"Accept": "text/csv", "User-Agent": "NexaOS-NexaCompat/1.0"},
            method="GET",
        )
        try:
            response = self._opener(request, timeout=self.timeout_seconds)
            with response:
                final_url = response.geturl()
                parsed = urllib.parse.urlsplit(final_url)
                if parsed.scheme != "https" or parsed.hostname != _URL_HOST or final_url != DATASET_URL:
                    raise UmuGameDatabaseError("The UMU database request redirected away from its pinned source.")
                if getattr(response, "status", 200) != 200:
                    raise UmuGameDatabaseError("The UMU database server did not return HTTP 200.")
                length = response.headers.get("Content-Length")
                if length is not None and int(length) > MAX_DATASET_BYTES:
                    raise UmuGameDatabaseError("The UMU game database exceeds its download size limit.")
                payload = response.read(MAX_DATASET_BYTES + 1)
        except UmuGameDatabaseError:
            raise
        except (OSError, ValueError, urllib.error.URLError, TimeoutError) as error:
            raise UmuGameDatabaseError("The upstream UMU game database could not be downloaded.") from error
        if not isinstance(payload, bytes) or not payload or len(payload) > MAX_DATASET_BYTES:
            raise UmuGameDatabaseError("The downloaded UMU game database is empty or too large.")
        return payload

    def load(self) -> UmuGameDatabaseSnapshot:
        cached = self._read_cache()
        if cached is not None:
            parsed_cache = parse_umu_game_database(cached[0])
            age = self._clock() - cached[1]
            if 0 <= age <= self.cache_max_age_seconds:
                return UmuGameDatabaseSnapshot(DATASET_REVISION, DATASET_UPDATED, parsed_cache, "private_cache")
        try:
            payload = self._download()
            entries = parse_umu_game_database(payload)
            self._write_cache(payload)
            return UmuGameDatabaseSnapshot(DATASET_REVISION, DATASET_UPDATED, entries, "upstream_download")
        except UmuGameDatabaseError:
            if cached is not None:
                return UmuGameDatabaseSnapshot(
                    DATASET_REVISION,
                    DATASET_UPDATED,
                    parse_umu_game_database(cached[0]),
                    "stale_private_cache",
                    stale=True,
                )
            raise


__all__ = [
    "DATASET_REVISION", "DATASET_UPDATED", "DATASET_URL", "SUPPORTED_UMU_STORES",
    "UmuGameDatabaseClient", "UmuGameDatabaseError", "UmuGameDatabaseSnapshot",
    "UmuGameEntry", "normalize_game_title", "parse_umu_game_database",
    "validate_umu_game_profile", "validate_umu_game_selection",
]
