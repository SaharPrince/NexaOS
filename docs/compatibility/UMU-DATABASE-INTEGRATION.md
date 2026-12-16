# UMU database integration

NexaCompat optionally uses the Open Wine Components UMU database to map a
registered game title and its explicitly selected store to the corresponding
UMU game ID. UMU consumes GAMEID and STORE to select game-specific Protonfixes
where an upstream fix exists.

## Source and snapshot

- Repository: https://github.com/Open-Wine-Components/umu-database
- Dataset: https://github.com/Open-Wine-Components/umu-database/blob/main/umu-database.csv
- UMU launcher environment documentation:
  https://github.com/Open-Wine-Components/umu-launcher/blob/main/docs/umu.1.scd
- Pinned dataset revision: 8c0ebce8531110dfd06720d1f20214a41df66a8a
- Dataset last changed in this snapshot: 2026-10-25
- Upstream repository license: GPL-3.0

NexaOS fetches only the CSV from a fixed HTTPS URL on explicit user action.
The CSV is parsed as bounded metadata, cached in a private user directory, and
never interpreted as code. NexaOS does not redistribute the upstream database,
import upstream Protonfixes modules, run community recipes, or download game
installers as part of this integration. Update the pinned commit deliberately
after reviewing its changes and license obligations.

## Matching and launch behavior

A user selects the exact storefront for a registered game. NexaCompat normalizes
Unicode and punctuation, but only accepts an exact normalized title match
within that store. It does not use substring matching or guess an ID when no
match exists. Multiple matches are shown for explicit user selection.

A selected record is stored with its UMU ID, store, codename, and dataset commit.
During UMU/Proton launch NexaCompat passes the stored UMU ID as GAMEID and the
chosen store as STORE. Workloads without a selected record keep the neutral
GAMEID=0 and have no STORE override. Installers run without a game ID; the
mapping is applied to subsequent registered-app launches.

The UMU database is intentionally incomplete: it focuses on games for which
Proton fixes are maintained. A missing record does not indicate that a game
cannot run. A selected record only requests upstream fixes; it does not prove
installation, gameplay, performance, multiplayer, or anti-cheat compatibility.
Publisher approval and NexaCompat's separate launch-policy checks always take
priority. A game-specific ID never overrides an anti-cheat block.

## Safety and reliability constraints

- HTTPS source is pinned to an immutable Git commit.
- Redirects away from the exact pinned raw GitHub URL are rejected.
- Download size, row count, column lengths, identifiers, and cache permissions
  are bounded and validated.
- The cache is user-owned, mode 0700 for its directory and 0600 for its file;
  writes are atomic.
- A stale but valid cache may be used when the network is unavailable, and the
  UI reports that the snapshot is stale.
- The database contents are data only. No script names or remote command text
  are executed.
- The selected mapping is metadata, not a compatibility test result.
