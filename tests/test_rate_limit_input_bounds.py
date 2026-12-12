import asyncio
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient
from starlette.responses import PlainTextResponse

from main import app
from rate_limit import ExternalToolRateLimitMiddleware


class RateLimitTests(unittest.TestCase):
    def make_middleware(self):
        middleware = ExternalToolRateLimitMiddleware(app)
        middleware.limits = {"external": 2, "heavy": 1}
        return middleware

    def test_external_limit_is_per_client_and_window(self):
        middleware = self.make_middleware()

        self.assertEqual(
            middleware._check("external", "192.0.2.1", 100.0),
            (True, 1, None),
        )
        self.assertEqual(
            middleware._check("external", "192.0.2.1", 101.0),
            (True, 0, None),
        )
        allowed, remaining, retry_after = middleware._check(
            "external", "192.0.2.1", 102.0
        )
        self.assertFalse(allowed)
        self.assertEqual(remaining, 0)
        self.assertEqual(retry_after, 58)

        # IP lain dan kelompok heavy tidak ikut terkunci.
        self.assertTrue(middleware._check("external", "192.0.2.2", 102.0)[0])
        self.assertTrue(middleware._check("heavy", "192.0.2.1", 102.0)[0])

        # Setelah sliding window lewat, request diterima lagi.
        self.assertTrue(middleware._check("external", "192.0.2.1", 161.0)[0])

    def test_dispatch_returns_429_with_retry_after(self):
        middleware = self.make_middleware()
        middleware.limits = {"external": 1, "heavy": 1}
        request = SimpleNamespace(
            method="POST",
            url=SimpleNamespace(path="/dns/dns-lookup"),
            client=SimpleNamespace(host="192.0.2.1"),
        )

        async def call_next(_request):
            return PlainTextResponse("ok")

        first = asyncio.run(middleware.dispatch(request, call_next))
        second = asyncio.run(middleware.dispatch(request, call_next))

        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.headers["x-ratelimit-limit"], "1")
        self.assertEqual(first.headers["x-ratelimit-remaining"], "0")
        self.assertEqual(second.status_code, 429)
        self.assertIn("retry-after", second.headers)
        self.assertIn("Terlalu banyak request", second.body.decode())

    def test_local_tool_and_get_are_not_rate_limited(self):
        middleware = self.make_middleware()
        middleware.limits = {"external": 0, "heavy": 0}

        async def call_next(_request):
            return PlainTextResponse("ok")

        for method, path in (
            ("GET", "/dns/dns-lookup"),
            ("POST", "/subnet"),
        ):
            request = SimpleNamespace(
                method=method,
                url=SimpleNamespace(path=path),
                client=SimpleNamespace(host="192.0.2.1"),
            )
            response = asyncio.run(middleware.dispatch(request, call_next))
            self.assertEqual(response.status_code, 200)

    def test_forwarded_for_is_used_only_when_proxy_headers_are_trusted(self):
        middleware = self.make_middleware()
        request = SimpleNamespace(
            method="POST",
            url=SimpleNamespace(path="/dns/dns-lookup"),
            client=SimpleNamespace(host="10.0.0.1"),
            headers={"x-forwarded-for": "203.0.113.9, 10.0.0.1"},
        )

        middleware.trust_proxy_headers = False
        self.assertEqual(middleware._client_ip(request), "10.0.0.1")

        middleware.trust_proxy_headers = True
        self.assertEqual(middleware._client_ip(request), "203.0.113.9")

    def test_limits_can_be_configured_or_disabled_by_environment(self):
        with patch.dict(
            os.environ,
            {
                "NET_TOOL_RATE_LIMIT_EXTERNAL_PER_MINUTE": "7",
                "NET_TOOL_RATE_LIMIT_HEAVY_PER_MINUTE": "0",
            },
        ):
            middleware = ExternalToolRateLimitMiddleware(app)

        self.assertEqual(middleware.limits, {"external": 7, "heavy": 0})
        self.assertTrue(middleware._check("heavy", "192.0.2.1", 100.0)[0])


class InputBoundTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_domain_input_is_bounded(self):
        response = self.client.post(
            "/dns/dns-lookup",
            data={"target": "a" * 254, "record_type": "A"},
        )
        self.assertEqual(response.status_code, 422)

    def test_proxy_credentials_are_bounded(self):
        response = self.client.post(
            "/proxy/proxy-checker",
            data={
                "proxy_url": "proxy.example:8080",
                "proto": "http",
                "username": "user",
                "password": "x" * 257,
            },
        )
        self.assertEqual(response.status_code, 422)

    def test_local_tool_input_is_bounded(self):
        response = self.client.post(
            "/subnet",
            data={"cidr": "1" * 65},
        )
        self.assertEqual(response.status_code, 422)

    def test_multiline_input_is_bounded(self):
        response = self.client.post(
            "/ip/cek-cidr",
            data={"ip": "192.0.2.1", "daftar_cidr": "x" * 4097},
        )
        self.assertEqual(response.status_code, 422)


if __name__ == "__main__":
    unittest.main()
