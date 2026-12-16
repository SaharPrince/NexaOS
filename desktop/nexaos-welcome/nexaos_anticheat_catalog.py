#!/usr/bin/env python3
"""Read-only browser for the offline community anti-cheat game catalogue."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QAbstractItemView, QComboBox, QDialog, QHBoxLayout, QHeaderView, QLabel,
    QLineEdit, QPlainTextEdit, QTableWidget, QTableWidgetItem, QVBoxLayout,
)

CATALOGUE_PATH = Path("/usr/share/nexaos/anti-cheat-games.json")
KNOWN_STATUSES = ("Supported", "Running", "Broken", "Denied", "Planned")
ALL_STATUSES_LABEL = "All community statuses"
ALL_ANTICHEATS_LABEL = "All anti-cheat systems"


class AntiCheatCatalogueError(ValueError):
    """Raised when the bundled catalogue snapshot is missing or invalid."""


@dataclass(frozen=True)
class CatalogueSource:
    project: str
    repository: str
    commit: str
    retrieved_at: str
    license: str
    source_url: str
    status_counts: dict[str, int]


@dataclass(frozen=True)
class AntiCheatGame:
    name: str
    slug: str
    url: str
    status: str
    anticheats: tuple[str, ...]
    notes: tuple[tuple[str, str], ...]
    updates: tuple[tuple[str, str, str], ...]
    store_ids: dict[str, Any]
    date_changed: str


@dataclass(frozen=True)
class CatalogueSnapshot:
    source: CatalogueSource
    games: tuple[AntiCheatGame, ...]


def _required_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AntiCheatCatalogueError(f"{label} must be a non-empty string")
    return value.strip()


def validate_catalogue_data(raw: Any) -> CatalogueSnapshot:
    """Validate schema while keeping upstream and NexaOS status distinct."""
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        raise AntiCheatCatalogueError("Unsupported anti-cheat catalogue schema")
    source_raw = raw.get("source")
    if not isinstance(source_raw, dict):
        raise AntiCheatCatalogueError("Catalogue source metadata is missing")
    counts_raw = source_raw.get("status_counts") or {}
    if not isinstance(counts_raw, dict):
        raise AntiCheatCatalogueError("source.status_counts must be an object")
    source = CatalogueSource(
        project=_required_text(source_raw.get("project"), "source.project"),
        repository=_required_text(source_raw.get("repository"), "source.repository"),
        commit=_required_text(source_raw.get("commit"), "source.commit"),
        retrieved_at=_required_text(source_raw.get("retrieved_at"), "source.retrieved_at"),
        license=_required_text(source_raw.get("license"), "source.license"),
        source_url=_required_text(source_raw.get("source_url"), "source.source_url"),
        status_counts={str(k): int(v) for k, v in counts_raw.items()},
    )
    games_raw = raw.get("games")
    if not isinstance(games_raw, list) or not games_raw:
        raise AntiCheatCatalogueError("Catalogue games must be a non-empty list")

    games: list[AntiCheatGame] = []
    seen_slugs: set[str] = set()
    for index, item in enumerate(games_raw):
        prefix = f"games[{index}]"
        if not isinstance(item, dict):
            raise AntiCheatCatalogueError(f"{prefix} must be an object")
        name = _required_text(item.get("name"), f"{prefix}.name")
        slug = _required_text(item.get("slug"), f"{prefix}.slug")
        status = _required_text(item.get("status"), f"{prefix}.status")
        if status not in KNOWN_STATUSES:
            raise AntiCheatCatalogueError(f"{prefix}.status is unknown: {status}")
        if slug in seen_slugs:
            raise AntiCheatCatalogueError(f"Duplicate game slug: {slug}")
        seen_slugs.add(slug)

        anti_raw = item.get("anticheats")
        if not isinstance(anti_raw, list) or any(
            not isinstance(value, str) or not value.strip() for value in anti_raw
        ):
            raise AntiCheatCatalogueError(f"{prefix}.anticheats must be a string array")

        notes_raw = item.get("notes", [])
        if not isinstance(notes_raw, list):
            raise AntiCheatCatalogueError(f"{prefix}.notes must be a list")
        notes: list[tuple[str, str]] = []
        for note in notes_raw:
            if isinstance(note, (list, tuple)) and note:
                note_text = str(note[0]).strip()
                reference = str(note[1]).strip() if len(note) > 1 else ""
            elif isinstance(note, str):
                note_text, reference = note.strip(), ""
            else:
                raise AntiCheatCatalogueError(f"{prefix}.notes contains an invalid entry")
            if note_text:
                notes.append((note_text, reference))

        updates_raw = item.get("updates", [])
        if not isinstance(updates_raw, list):
            raise AntiCheatCatalogueError(f"{prefix}.updates must be a list")
        updates: list[tuple[str, str, str]] = []
        for update in updates_raw:
            if not isinstance(update, dict):
                raise AntiCheatCatalogueError(f"{prefix}.updates contains an invalid entry")
            updates.append((
                str(update.get("name", "")).strip(),
                str(update.get("date", "")).strip(),
                str(update.get("reference", "")).strip(),
            ))
        store_ids = item.get("storeIds", {})
        if not isinstance(store_ids, dict):
            raise AntiCheatCatalogueError(f"{prefix}.storeIds must be an object")

        games.append(AntiCheatGame(
            name=name, slug=slug, url=str(item.get("url", "")).strip(),
            status=status, anticheats=tuple(x.strip() for x in anti_raw),
            notes=tuple(notes), updates=tuple(updates), store_ids=store_ids,
            date_changed=str(item.get("dateChanged", "")).strip(),
        ))

    actual_counts: dict[str, int] = {}
    for game in games:
        actual_counts[game.status] = actual_counts.get(game.status, 0) + 1
    if source.status_counts and source.status_counts != actual_counts:
        raise AntiCheatCatalogueError("source.status_counts do not match game records")
    return CatalogueSnapshot(source=source, games=tuple(games))


def load_catalogue(path: Path = CATALOGUE_PATH) -> CatalogueSnapshot:
    """Load the fixed offline catalogue snapshot."""
    try:
        with path.open("r", encoding="utf-8") as stream:
            raw = json.load(stream)
    except FileNotFoundError as error:
        raise AntiCheatCatalogueError(f"Catalogue is not installed at {path}") from error
    except (OSError, json.JSONDecodeError) as error:
        raise AntiCheatCatalogueError(f"Could not read catalogue: {error}") from error
    return validate_catalogue_data(raw)


def filter_games(
    games: tuple[AntiCheatGame, ...] | list[AntiCheatGame],
    query: str = "",
    status: str | None = None,
    anti_cheat: str | None = None,
) -> tuple[AntiCheatGame, ...]:
    """Filter source records without launching or modifying game files."""
    needle = query.strip().casefold()
    result = []
    for game in games:
        if status and status != ALL_STATUSES_LABEL and game.status != status:
            continue
        if anti_cheat and anti_cheat != ALL_ANTICHEATS_LABEL and anti_cheat not in game.anticheats:
            continue
        searchable = " ".join((game.name, game.slug, *game.anticheats)).casefold()
        if needle and needle not in searchable:
            continue
        result.append(game)
    return tuple(result)


def _game_details(game: AntiCheatGame) -> str:
    lines = [
        game.name, "",
        f"Community catalogue status: {game.status}",
        "Publisher/vendor opt-in: not independently verified by NexaOS",
        "NexaOS compatibility test: not yet tested",
        f"Anti-cheat: {', '.join(game.anticheats) if game.anticheats else 'Not listed'}",
        f"Last upstream entry change: {game.date_changed or 'Not recorded'}",
    ]
    if game.store_ids:
        lines.extend(("", "Store identifiers:"))
        for store, value in sorted(game.store_ids.items()):
            lines.append(f"  {store}: {json.dumps(value, ensure_ascii=False, sort_keys=True)}")
    if game.url:
        lines.extend(("", f"Game reference: {game.url}"))
    if game.notes:
        lines.extend(("", "Community notes:"))
        for note, reference in game.notes:
            lines.append(f"  - {note}")
            if reference:
                lines.append(f"    Source: {reference}")
    if game.updates:
        lines.extend(("", "Recent recorded updates:"))
        for title, date, reference in reversed(game.updates[-5:]):
            lines.append(f"  - {date}: {title}")
            if reference:
                lines.append(f"    Source: {reference}")
    return "\n".join(lines)


class AntiCheatCatalogueDialog(QDialog):
    """Read-only UI for community anti-cheat game records."""

    def __init__(self, parent=None, catalogue: CatalogueSnapshot | None = None,
                 catalogue_path: Path = CATALOGUE_PATH) -> None:
        super().__init__(parent)
        self.catalogue = catalogue if catalogue is not None else load_catalogue(catalogue_path)
        self.visible_games: tuple[AntiCheatGame, ...] = ()
        self.setWindowTitle("Anti-Cheat Game Catalogue")
        self.setMinimumSize(900, 620)
        self.resize(1040, 720)

        layout = QVBoxLayout(self)
        heading = QLabel("Anti-Cheat Game Catalogue")
        heading.setStyleSheet("font-size: 22px; font-weight: 700;")
        layout.addWidget(heading)
        self.disclaimer_label = QLabel(
            "Community discovery data only. It does not prove publisher enablement or "
            "NexaOS compatibility. No games are launched or modified from this catalogue."
        )
        self.disclaimer_label.setWordWrap(True)
        layout.addWidget(self.disclaimer_label)

        filters = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search game or anti-cheat...")
        filters.addWidget(self.search_input, 2)
        self.status_filter = QComboBox()
        self.status_filter.addItem(ALL_STATUSES_LABEL)
        for status in KNOWN_STATUSES:
            self.status_filter.addItem(status)
        filters.addWidget(self.status_filter, 1)
        self.anti_cheat_filter = QComboBox()
        self.anti_cheat_filter.addItem(ALL_ANTICHEATS_LABEL)
        anti_cheat_names = sorted({
            anti_cheat for game in self.catalogue.games for anti_cheat in game.anticheats
        }, key=str.casefold)
        for anti_cheat in anti_cheat_names:
            self.anti_cheat_filter.addItem(anti_cheat)
        filters.addWidget(self.anti_cheat_filter, 1)
        layout.addLayout(filters)

        self.count_label = QLabel()
        layout.addWidget(self.count_label)
        self.games_table = QTableWidget(0, 3)
        self.games_table.setHorizontalHeaderLabels(("Game", "Community status", "Anti-cheat"))
        self.games_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.games_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.games_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.games_table.setAlternatingRowColors(True)
        self.games_table.verticalHeader().setVisible(False)
        header = self.games_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.games_table, 3)

        self.detail_view = QPlainTextEdit()
        self.detail_view.setReadOnly(True)
        self.detail_view.setPlaceholderText("Select a game to view its source notes.")
        self.detail_view.document().setMaximumBlockCount(500)
        layout.addWidget(self.detail_view, 2)

        source = self.catalogue.source
        self.source_label = QLabel(
            f"Source: {source.project} • upstream commit {source.commit[:12]} • "
            f"snapshot {source.retrieved_at} • {len(self.catalogue.games)} entries"
        )
        self.source_label.setWordWrap(True)
        layout.addWidget(self.source_label)

        self.search_input.textChanged.connect(self.refresh_rows)
        self.status_filter.currentTextChanged.connect(self.refresh_rows)
        self.anti_cheat_filter.currentTextChanged.connect(self.refresh_rows)
        self.games_table.itemSelectionChanged.connect(self.show_selected_game)
        self.refresh_rows()

    def refresh_rows(self) -> None:
        self.visible_games = filter_games(
            self.catalogue.games,
            query=self.search_input.text(),
            status=self.status_filter.currentText(),
            anti_cheat=self.anti_cheat_filter.currentText(),
        )
        self.games_table.clearContents()
        self.games_table.setRowCount(len(self.visible_games))
        for row, game in enumerate(self.visible_games):
            name_item = QTableWidgetItem(game.name)
            name_item.setData(Qt.ItemDataRole.UserRole, game.slug)
            self.games_table.setItem(row, 0, name_item)
            self.games_table.setItem(row, 1, QTableWidgetItem(game.status))
            self.games_table.setItem(row, 2, QTableWidgetItem(", ".join(game.anticheats)))
        self.count_label.setText(
            f"Showing {len(self.visible_games)} of {len(self.catalogue.games)} tracked games"
        )
        if self.visible_games:
            self.games_table.selectRow(0)
            self.show_selected_game()
        else:
            self.detail_view.setPlainText("No games match the current filters.")

    def show_selected_game(self) -> None:
        row = self.games_table.currentRow()
        if 0 <= row < len(self.visible_games):
            self.detail_view.setPlainText(_game_details(self.visible_games[row]))


__all__ = [
    "ALL_ANTICHEATS_LABEL", "ALL_STATUSES_LABEL", "AntiCheatCatalogueDialog",
    "AntiCheatCatalogueError", "AntiCheatGame", "CATALOGUE_PATH",
    "CatalogueSnapshot", "CatalogueSource", "KNOWN_STATUSES",
    "filter_games", "load_catalogue", "validate_catalogue_data",
]
