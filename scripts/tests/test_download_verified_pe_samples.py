"""Regression tests for transient upstream PE sample download failures."""
from __future__ import annotations

from io import BytesIO
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

SCRIPT = Path(__file__).resolve().parents[1] / "download-verified-pe-samples.py"
SPEC = importlib.util.spec_from_file_location("download_verified_pe_samples", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class DownloadRetryTests(unittest.TestCase):
    def test_github_618_retries_with_cache_buster_and_no_cache_headers(self) -> None:
        url = "https://github.com/example/project/releases/download/v1/sample.zip"
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            if len(requests) == 1:
                raise HTTPError(request.full_url, 618, "Expired signed URL", None, None)
            return BytesIO(b"verified test payload")

        with patch.object(MODULE.urllib.request, "urlopen", side_effect=fake_urlopen), patch.object(
            MODULE.time, "sleep"
        ):
            self.assertEqual(MODULE.download(url), b"verified test payload")

        self.assertEqual(len(requests), 2)
        self.assertNotEqual(requests[0].full_url, requests[1].full_url)
        self.assertIn("nexa_cache_bust", parse_qs(urlsplit(requests[1].full_url).query))
        self.assertEqual(requests[1].get_header("Cache-control"), "no-cache")
        self.assertEqual(requests[1].get_header("Pragma"), "no-cache")

    def test_non_retryable_http_error_fails_immediately(self) -> None:
        url = "https://github.com/example/project/releases/download/v1/missing.zip"
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            raise HTTPError(request.full_url, 404, "Not found", None, None)

        with patch.object(MODULE.urllib.request, "urlopen", side_effect=fake_urlopen), patch.object(
            MODULE.time, "sleep"
        ):
            with self.assertRaises(HTTPError):
                MODULE.download(url)

        self.assertEqual(len(requests), 1)


if __name__ == "__main__":
    unittest.main()
