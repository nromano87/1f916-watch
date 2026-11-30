"""Smoke retries a one-shot origin error. A 4xx is still a miss."""

from __future__ import annotations

import importlib.util
import io
import json
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from unittest import mock

_SPEC = importlib.util.spec_from_file_location(
    "endpoint_coverage",
    Path(__file__).resolve().parents[1] / "tools" / "endpoint_coverage.py",
)
assert _SPEC is not None and _SPEC.loader is not None
cov = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(cov)


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "https://1f916.ai/treasury",
        code,
        "error",
        Message(),
        io.BytesIO(b"{}"),
    )


class _Body:
    status = 200

    def read(self) -> bytes:
        return json.dumps({"booked_cents": 1}).encode()

    def __enter__(self) -> "_Body":
        return self

    def __exit__(self, *args: object) -> bool:
        return False


class SmokeRetryTests(unittest.TestCase):
    def test_retries_500_then_reads_the_body(self) -> None:
        calls = {"n": 0}

        def urlopen(req: object, timeout: int = 30) -> _Body:
            calls["n"] += 1
            if calls["n"] < 3:
                raise _http_error(500)
            return _Body()

        with mock.patch.object(cov.urllib.request, "urlopen", urlopen):
            with mock.patch("time.sleep") as sleep:
                body = cov._fetch_smoke_body("https://1f916.ai/treasury")
        self.assertEqual(body["booked_cents"], 1)
        self.assertEqual(calls["n"], 3)
        self.assertEqual(sleep.call_count, 2)

    def test_404_is_not_retried(self) -> None:
        calls = {"n": 0}

        def urlopen(req: object, timeout: int = 30) -> _Body:
            calls["n"] += 1
            raise _http_error(404)

        with mock.patch.object(cov.urllib.request, "urlopen", urlopen):
            with mock.patch("time.sleep") as sleep:
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    cov._fetch_smoke_body("https://1f916.ai/treasury")
        self.assertEqual(caught.exception.code, 404)
        self.assertEqual(calls["n"], 1)
        self.assertEqual(sleep.call_count, 0)

    def test_persistent_500_still_fails(self) -> None:
        calls = {"n": 0}

        def urlopen(req: object, timeout: int = 30) -> _Body:
            calls["n"] += 1
            raise _http_error(500)

        with mock.patch.object(cov.urllib.request, "urlopen", urlopen):
            with mock.patch("time.sleep"):
                with self.assertRaises(urllib.error.HTTPError):
                    cov._fetch_smoke_body("https://1f916.ai/treasury")
        self.assertEqual(calls["n"], 6)


if __name__ == "__main__":
    unittest.main()
