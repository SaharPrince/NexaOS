# Offline anti-cheat game catalogue

This directory vendors the community-maintained game records from
[Are We Anti-Cheat Yet?](https://github.com/AreWeAntiCheatYet/AreWeAntiCheatYet),
under its MIT License. The original copyright and permission notice is included
in `ARE-WE-ANTI-CHEAT-YET-MIT-LICENSE.txt`.

The snapshot in `are-we-anti-cheat-yet.json` was retrieved on December 6, 2026
from upstream commit
[`4e999a073a4da561b3aebfc68259fc08ed39ae08`](https://github.com/AreWeAntiCheatYet/AreWeAntiCheatYet/commit/4e999a073a4da561b3aebfc68259fc08ed39ae08).
It contains all 1,167 records in that upstream `games.json` file. The source
dataset records 196 Supported, 281 Running, 636 Broken, 52 Denied, and 2
Planned titles at that snapshot.

**This is community discovery data, not a publisher/vendor guarantee and not a
NexaOS test report.** The desktop catalogue deliberately shows the upstream
status separately from publisher enablement and NexaOS's own test result.
NexaOS marks all imported games as "not yet tested" until a real validation is
recorded for an exact game build, anti-cheat mode, Proton version, kernel, and
hardware configuration.

Refresh the snapshot intentionally with:

```sh
python3 scripts/update-anti-cheat-catalogue.py --refresh
```

Validate the checked-in snapshot without network access with:

```sh
python3 scripts/update-anti-cheat-catalogue.py --check
```

The updater validates the known upstream status taxonomy, unique game slugs,
required data types, and source commit before atomically replacing the snapshot.
Review the resulting diff and source changes before committing an update.

Upstream contributors maintain the game information and change history. The
upstream README credits the community for information and updates and lists
SteamGridDB separately for banners and logos; NexaOS vendors the game records,
not those images.
