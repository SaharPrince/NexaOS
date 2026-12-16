#!/usr/bin/env python3
"""Read-only EAC Linux v2 preflight command and compatibility import shim."""
from __future__ import annotations

import sys
from pathlib import Path

DESKTOP_MODULES = Path(__file__).resolve().parents[1] / "desktop" / "nexaos-welcome"
sys.path.insert(0, str(DESKTOP_MODULES))

from nexaos_anticheat_readiness import (  # noqa: E402
    Check,
    build_report,
    collect_checks,
    collect_eac_linux_v2_host_readiness,
    main,
)

__all__ = (
    "Check",
    "build_report",
    "collect_checks",
    "collect_eac_linux_v2_host_readiness",
    "main",
)


if __name__ == "__main__":
    raise SystemExit(main())
