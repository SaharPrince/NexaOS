from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from nexaos_compat_runtime import NexaCompatClient, NexaCompatError


class NexaCompatClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="nexa-compat-client-")
        self.root = Path(self.temporary.name)
        self.helper = self.root / "nexa-compat"
        self.helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.helper.chmod(0o700)
        self.wine = self.root / "wine"
        self.wine.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.wine.chmod(0o700)
        self.calls: list[tuple[list[str], dict]] = []

        def process_runner(command, **kwargs):
            self.calls.append((list(command), kwargs))
            response = json.dumps(
                {
                    "protocol_version": 1,
                    "plan": {
                        "status": "ready",
                        "backend": "wine",
                        "graphics": "none",
                        "launch_permitted": True,
                    },
                }
            )
            return SimpleNamespace(returncode=0, stdout=response, stderr="")

        self.process_runner = process_runner
        self.client = NexaCompatClient(self.helper, process_runner=process_runner)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_sends_one_bounded_versioned_request_to_fixed_helper(self) -> None:
        plan = self.client.plan_desktop_application(self.wine)
        self.assertEqual(plan.status, "ready")
        self.assertEqual(plan.backend, "wine")
        self.assertTrue(plan.launch_permitted)
        command, options = self.calls[0]
        self.assertEqual(command, [str(self.helper), "plan"])
        self.assertTrue(options["close_fds"])
        self.assertEqual(options["timeout"], 5.0)
        self.assertEqual(options["env"]["PATH"], "/usr/bin:/usr/games:/bin")
        payload = json.loads(options["input"])
        self.assertEqual(payload["protocol_version"], 1)
        self.assertEqual(payload["request"]["workload"], "desktop_application")
        self.assertEqual(payload["inventory"]["backends"][0]["kind"], "wine")

    def test_missing_wine_is_reported_to_policy_core_as_unavailable(self) -> None:
        missing = self.root / "missing-wine"
        self.client.plan_desktop_application(missing)
        payload = json.loads(self.calls[0][1]["input"])
        self.assertEqual(payload["inventory"]["backends"], [])

    def test_refuses_symlinked_or_group_world_writable_helper(self) -> None:
        linked = self.root / "linked-helper"
        linked.symlink_to(self.helper)
        with self.assertRaises(NexaCompatError):
            NexaCompatClient(linked).plan_desktop_application(self.wine)

        self.helper.chmod(0o722)
        with self.assertRaises(NexaCompatError):
            self.client.plan_desktop_application(self.wine)

    def test_refuses_nonzero_exit_invalid_json_and_bad_plan_shape(self) -> None:
        self.client._process_runner = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=2, stdout="", stderr="invalid"
        )
        with self.assertRaises(NexaCompatError):
            self.client.plan_desktop_application(self.wine)

        self.client._process_runner = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0, stdout="not json", stderr=""
        )
        with self.assertRaises(NexaCompatError):
            self.client.plan_desktop_application(self.wine)

        self.client._process_runner = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"protocol_version": 1, "plan": {"launch_permitted": "yes"}}),
            stderr="",
        )
        with self.assertRaises(NexaCompatError):
            self.client.plan_desktop_application(self.wine)

    def test_timeout_fails_closed(self) -> None:
        def timeout(*_args, **_kwargs):
            raise subprocess.TimeoutExpired("nexa-compat", 5)

        self.client._process_runner = timeout
        with self.assertRaises(NexaCompatError):
            self.client.plan_desktop_application(self.wine)


if __name__ == "__main__":
    unittest.main()
