#!/usr/bin/env python3
"""NexaCompat JSON bridge used by NexaOS's application and game managers.

This module only asks the fixed system policy helper for a plan. Actual
execution remains in reviewed runtime adapters; a missing or invalid planner
fails closed rather than silently bypassing NexaCompat.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

SYSTEM_PATH = "/usr/bin:/usr/games:/bin"
DEFAULT_HELPER = Path("/usr/lib/nexaos/nexa-compat")
MAX_RESPONSE_BYTES = 32 * 1024


class NexaCompatError(RuntimeError):
    """NexaCompat could not produce a trustworthy runtime plan."""


@dataclass(frozen=True)
class CompatibilityPlan:
    status: str
    backend: str | None
    graphics: str | None
    launch_permitted: bool


class NexaCompatClient:
    """Call the fixed NexaCompat planner with bounded, versioned JSON."""

    def __init__(
        self,
        executable: Path | str = DEFAULT_HELPER,
        process_runner: Callable = subprocess.run,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.executable = Path(executable)
        self._process_runner = process_runner
        self.timeout_seconds = timeout_seconds

    def _resolve_helper(self) -> Path:
        try:
            info = self.executable.lstat()
        except OSError as error:
            raise NexaCompatError(
                "The NexaCompat policy engine is not installed. Repair the NexaOS compatibility components."
            ) from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise NexaCompatError("The NexaCompat policy engine is not a regular system executable.")
        if info.st_mode & 0o022 or not os.access(self.executable, os.X_OK):
            raise NexaCompatError("The NexaCompat policy engine has unsafe permissions or is not executable.")
        try:
            resolved = self.executable.resolve(strict=True)
        except OSError as error:
            raise NexaCompatError("The NexaCompat policy engine could not be resolved.") from error
        if resolved != self.executable.absolute():
            raise NexaCompatError("The NexaCompat policy engine path changed unexpectedly.")
        return resolved

    @staticmethod
    def _is_executable(path: Path) -> bool:
        try:
            info = path.lstat()
        except OSError:
            return False
        return (
            not stat.S_ISLNK(info.st_mode)
            and stat.S_ISREG(info.st_mode)
            and os.access(path, os.X_OK)
        )

    def plan_desktop_application(self, wine_executable: Path | str) -> CompatibilityPlan:
        """Plan a standard Windows desktop app using installed Wine capabilities."""
        wine_path = Path(wine_executable)
        wine_available = self._is_executable(wine_path)
        backends = []
        if wine_available:
            backends.append(
                {
                    "kind": "wine",
                    "wine_d3d_available": True,
                    "dxvk_available": self._is_executable(Path("/usr/bin/dxvk-setup")),
                    "vkd3d_proton_available": Path(
                        "/usr/share/wine/vkd3d-proton"
                    ).is_dir(),
                }
            )

        payload = {
            "protocol_version": 1,
            "request": {
                "workload": "desktop_application",
                "graphics": "none",
                "anti_cheat": "not_required",
            },
            "inventory": {"backends": backends},
        }
        helper = self._resolve_helper()
        environment = {
            "HOME": str(Path.home()),
            "PATH": SYSTEM_PATH,
            "LANG": os.environ.get("LANG", "C.UTF-8"),
        }
        try:
            result = self._process_runner(
                [str(helper), "plan"],
                input=json.dumps(payload, separators=(",", ":")),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                env=environment,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise NexaCompatError("The NexaCompat policy engine timed out.") from error
        except OSError as error:
            raise NexaCompatError(f"Could not run the NexaCompat policy engine: {error}") from error

        stdout = result.stdout if isinstance(result.stdout, str) else ""
        if len(stdout.encode("utf-8", errors="replace")) > MAX_RESPONSE_BYTES:
            raise NexaCompatError("The NexaCompat policy response exceeded its size limit.")
        if result.returncode != 0:
            raise NexaCompatError("The NexaCompat policy engine rejected the planning request.")
        try:
            response = json.loads(stdout)
        except json.JSONDecodeError as error:
            raise NexaCompatError("The NexaCompat policy engine returned invalid JSON.") from error
        if not isinstance(response, dict) or response.get("protocol_version") != 1:
            raise NexaCompatError("The NexaCompat policy response has an unsupported protocol version.")
        raw_plan = response.get("plan")
        if not isinstance(raw_plan, dict):
            raise NexaCompatError("The NexaCompat policy response is missing its plan.")
        status = raw_plan.get("status")
        backend = raw_plan.get("backend")
        graphics = raw_plan.get("graphics")
        launch_permitted = raw_plan.get("launch_permitted")
        if (
            not isinstance(status, str)
            or backend is not None and not isinstance(backend, str)
            or graphics is not None and not isinstance(graphics, str)
            or not isinstance(launch_permitted, bool)
        ):
            raise NexaCompatError("The NexaCompat policy response contains invalid plan fields.")
        return CompatibilityPlan(status, backend, graphics, launch_permitted)
