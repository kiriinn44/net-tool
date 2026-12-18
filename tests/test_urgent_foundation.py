import asyncio
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from starlette.responses import PlainTextResponse

from client_ip import resolve_client_ip
from config import PROJECT_ROOT, scan_tools
from external_limits import Deadline, DeadlineExceeded
from main import app
from rate_limit import ExternalToolRateLimitMiddleware
from tools.DNS.dns_lookup import service_dns
from tools.DNS.subdomain_finder import service_subdomain_finder
from tools.proxy.proxy_checker import service_proxy_checker
from tools.proxy.proxy_checker.service_proxy_checker import cek_proxy


client = TestClient(app)


def test_contract_seventeen_tools_sidebar_home_and_routes():
    sidebar, routers = scan_tools()
    tools = [item for group in sidebar for item in group["menus"]]
    urls = [item["url"] for item in tools]

    assert len(tools) == 17
    assert len(routers) == 17
    assert len(urls) == len(set(urls))

    home = client.get("/")
    assert home.status_code == 200
    for item in tools:
        assert f'href="{item["url"]}"' in home.text
        response = client.get(item["url"])
        assert response.status_code == 200, item["url"]


def test_app_imports_and_serves_from_other_working_directory(tmp_path):
    code = """
from fastapi.testclient import TestClient
from main import app
client = TestClient(app)
assert client.get('/').status_code == 200
assert client.get('/subnet').status_code == 200
assert client.get('/static/style.css').status_code == 200
print('ok')
"""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT_ROOT)
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ok" in result.stdout


def test_client_ip_trust_rules():
    headers = {
        "cf-connecting-ip": "203.0.113.10",
        "x-forwarded-for": "198.51.100.99, 203.0.113.20",
    }
    ip, source = resolve_client_ip(headers, "10.0.0.1", trusted=True)
    assert (str(ip), source) == ("203.0.113.10", "CF-Connecting-IP")

    ip, source = resolve_client_ip(
        {"x-forwarded-for": "198.51.100.99, 203.0.113.20"},
        "10.0.0.1",
        trusted=True,
    )
    assert (str(ip), source) == ("203.0.113.20", "X-Forwarded-For")

    ip, source = resolve_client_ip(headers, "192.0.2.55", trusted=False)
    assert (str(ip), source) == ("192.0.2.55", "Remote address")

    with patch.dict(os.environ, {"RENDER": "true"}, clear=True):
        ip, source = resolve_client_ip(headers, "10.0.0.1")
    assert (str(ip), source) == ("203.0.113.10", "CF-Connecting-IP")


def test_external_concurrency_limit_returns_503_without_deadlock():
    middleware = ExternalToolRateLimitMiddleware(app)
    middleware.limits = {"external": 0, "heavy": 0}
    middleware._semaphores["heavy"] = __import__("threading").BoundedSemaphore(1)
    request = SimpleNamespace(
        method="POST",
        url=SimpleNamespace(path="/proxy/proxy-checker"),
        client=SimpleNamespace(host="192.0.2.1"),
        headers={},
    )

    async def call_next(_request):
        return PlainTextResponse("ok")

    assert middleware._semaphores["heavy"].acquire(blocking=False)
    try:
        response = asyncio.run(middleware.dispatch(request, call_next))
    finally:
        middleware._semaphores["heavy"].release()
    assert response.status_code == 503
    assert response.headers["retry-after"] == "1"

    response = asyncio.run(middleware.dispatch(request, call_next))
    assert response.status_code == 200


def _doh(records, success=True, status="NOERROR - query DNS berhasil."):
    return {
        "resolver": "Cloudflare DNS-over-HTTPS",
        "status": status,
        "success": success,
        "records": records,
    }


def test_proxy_hostname_fake_ip_from_doh_is_blocked():
    def fake_doh(name, record_type, deadline=None):
        if record_type == "A":
            return _doh([{"type": "A", "data": "198.18.0.10"}])
        return _doh([])

    with patch.object(
        service_proxy_checker, "lookup_via_direct_doh", side_effect=fake_doh
    ):
        with pytest.raises(ValueError, match="diblokir"):
            cek_proxy("proxy.example.com:8080")


def test_proxy_hostname_follows_cname_via_doh():
    def fake_doh(name, record_type, deadline=None):
        if name == "proxy.example.com":
            return _doh([{"type": "CNAME", "data": "edge.example.net."}])
        if record_type == "A":
            return _doh([{"type": "A", "data": "8.8.8.8"}])
        return _doh([])

    with patch.object(
        service_proxy_checker, "lookup_via_direct_doh", side_effect=fake_doh
    ), patch.object(
        service_proxy_checker,
        "_fetch_via_http_proxy",
        return_value=(200, '{"origin": "8.8.8.8"}'),
    ) as fetch:
        result = cek_proxy("proxy.example.com:8080", proto="https")

    assert result["status"] == "Aktif"
    assert fetch.call_args.args[2] == "8.8.8.8"
    assert fetch.call_args.args[6] == "proxy.example.com"


def test_proxy_hostname_doh_failure_never_uses_system_dns():
    failure = _doh(
        [], success=False, status="Query gagal: resolver unavailable"
    )
    with patch.object(
        service_proxy_checker, "lookup_via_direct_doh", return_value=failure
    ), patch.object(service_proxy_checker.socket, "getaddrinfo") as system_dns:
        with pytest.raises(ValueError, match="DoH direct"):
            cek_proxy("proxy.example.com:8080")
    system_dns.assert_not_called()


def test_proxy_hostname_ip_attempts_are_capped():
    def fake_doh(name, record_type, deadline=None):
        if record_type == "A":
            return _doh([
                {"type": "A", "data": f"8.8.8.{index}"}
                for index in range(1, 10)
            ])
        return _doh([])

    attempts = []

    def fake_fetch(*args, **kwargs):
        attempts.append(args[2])
        raise ConnectionError("gagal")

    with patch.object(
        service_proxy_checker, "lookup_via_direct_doh", side_effect=fake_doh
    ), patch.object(
        service_proxy_checker, "_fetch_via_http_proxy", side_effect=fake_fetch
    ):
        result = cek_proxy("proxy.example.com:8080")

    assert result["status"] == "Gagal"
    assert len(attempts) == service_proxy_checker.MAX_PROXY_IPS


def test_proxy_recv_deadline_stops_slow_drip():
    now = [100.0]
    deadline = Deadline(1, clock=lambda: now[0])

    class SlowSocket:
        def settimeout(self, timeout):
            assert timeout > 0

        def recv(self, size):
            now[0] += 0.6
            return b"x"

    with pytest.raises(DeadlineExceeded):
        service_proxy_checker._recv_limited(SlowSocket(), deadline=deadline)


def test_doh_response_size_is_capped():
    resolver = service_dns.DOH_RESOLVERS[0]
    client_mock = MagicMock()
    response = (
        client_mock.__enter__.return_value.stream.return_value.__enter__.return_value
    )
    response.iter_bytes.return_value = [
        b"x" * (service_dns.MAX_DOH_RESPONSE_BYTES + 1)
    ]
    with patch.object(service_dns.httpx, "Client", return_value=client_mock):
        with pytest.raises(ValueError, match="terlalu besar"):
            service_dns._request_doh(
                resolver,
                {"name": "example.com", "type": "A"},
                "application/dns-json",
                deadline=Deadline(5),
            )


def test_subdomain_finder_respects_expired_deadline():
    expired = Deadline.at(0)
    with patch.object(
        service_subdomain_finder, "Deadline", return_value=expired
    ), patch.object(
        service_subdomain_finder, "lookup_via_direct_doh"
    ) as lookup:
        result = service_subdomain_finder.find_subdomains("example.com")

    assert result["found"] == []
    lookup.assert_not_called()
