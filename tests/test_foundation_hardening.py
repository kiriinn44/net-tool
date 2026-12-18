"""Regresi batch fondasi: pin dependensi, CI, security header,
halaman error, dan endpoint /health."""

import ast
import pytest
import os
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.responses import PlainTextResponse

from config import PROJECT_ROOT, scan_tools
from errors import error_response, register_error_handlers
from main import app
from rate_limit import ExternalToolRateLimitMiddleware
from security_headers import SecurityHeadersMiddleware

client = TestClient(app, raise_server_exceptions=False)

EXPECTED_SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
}


def assert_security_headers(response):
    for name, value in EXPECTED_SECURITY_HEADERS.items():
        assert response.headers[name] == value, name
    assert "camera=()" in response.headers["permissions-policy"]
    csp = response.headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    # DNS Leak Test mem-fetch bash.ws dari browser; CSP harus mengizinkan
    # host itu saja, bukan semua origin.
    assert "connect-src 'self' https://bash.ws https://*.bash.ws" in csp


def test_security_headers_on_home_static_and_tool_pages():
    for path in ("/", "/static/style.css", "/subnet", "/dns/dns-leak"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert_security_headers(response)


def test_hsts_only_on_https_or_trusted_forwarded_proto():
    plain = client.get("/")
    assert "strict-transport-security" not in plain.headers

    # X-Forwarded-Proto dari pengunjung tidak dipercaya secara default.
    spoofed = client.get("/", headers={"x-forwarded-proto": "https"})
    assert "strict-transport-security" not in spoofed.headers

    with patch.dict(os.environ, {"NET_TOOL_TRUST_PROXY_HEADERS": "1"}):
        trusted = client.get("/", headers={"x-forwarded-proto": "https"})
    assert trusted.headers["strict-transport-security"] == "max-age=31536000"


def test_health_is_light_json_with_tool_count():
    sidebar, _routers = scan_tools()
    expected_tools = 17
    assert sum(len(group["menus"]) for group in sidebar) == expected_tools

    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "tools": expected_tools}
    assert response.headers["cache-control"] == "no-store"
    assert_security_headers(response)

    # /health tidak masuk kelompok rate limit tool eksternal.
    middleware = ExternalToolRateLimitMiddleware(app)
    assert middleware._group_for_path("/health") is None


def test_404_html_for_browser_and_json_for_api_client():
    html = client.get("/halaman-tidak-ada")
    assert html.status_code == 404
    assert html.headers["content-type"].startswith("text/html")
    assert "404" in html.text
    assert "Halaman tidak ditemukan" in html.text
    assert 'href="/"' in html.text
    assert_security_headers(html)

    api = client.get(
        "/halaman-tidak-ada", headers={"accept": "application/json"}
    )
    assert api.status_code == 404
    assert api.json()["status"] == 404
    assert "tidak ada" in api.json()["detail"]


def test_405_keeps_allow_header():
    response = client.post("/")
    assert response.status_code == 405
    assert "GET" in response.headers["allow"]
    assert "Metode tidak diizinkan" in response.text
    assert_security_headers(response)


def test_422_html_generic_and_json_without_input_echo():
    secret_input = "x" * 100
    html = client.post("/ip/cek-ip", data={"ip": secret_input})
    assert html.status_code == 422
    assert "Isian tidak valid" in html.text
    assert secret_input not in html.text

    api = client.post(
        "/ip/cek-ip",
        data={"ip": secret_input},
        headers={"accept": "application/json"},
    )
    assert api.status_code == 422
    body = api.json()
    assert body["status"] == 422
    assert body["errors"], "detail field validasi harus ada untuk klien JSON"
    assert secret_input not in api.text
    for error in body["errors"]:
        assert set(error) == {"loc", "msg", "type"}


def test_json_endpoint_stays_json_even_for_browser_accept():
    # Kontrak POST /dns/dns-leak/id adalah JSON; error-nya pun JSON.
    with patch(
        "tools.DNS.dns_leak.router.ambil_run_id",
        side_effect=ValueError("provider gagal"),
    ):
        response = client.post(
            "/dns/dns-leak/id", headers={"accept": "text/html"}
        )
    assert response.status_code == 502
    assert response.headers["content-type"].startswith("application/json")
    assert response.json() == {"detail": "provider gagal"}


def test_500_generic_message_with_security_headers():
    boom_app = FastAPI()
    boom_app.add_middleware(SecurityHeadersMiddleware)
    register_error_handlers(boom_app)

    @boom_app.get("/meledak")
    def meledak():
        raise RuntimeError("detail internal rahasia /path/server")

    boom_client = TestClient(boom_app, raise_server_exceptions=False)
    response = boom_client.get("/meledak")
    assert response.status_code == 500
    assert "Terjadi kesalahan di server" in response.text
    assert "rahasia" not in response.text
    assert "/path/server" not in response.text
    assert_security_headers(response)


def test_rate_limit_429_and_503_keep_retry_after_and_security_headers():
    middleware = ExternalToolRateLimitMiddleware(app)
    middleware.limits = {"external": 1, "heavy": 1}

    async def call_next(_request):
        return PlainTextResponse("ok")

    import asyncio

    request = SimpleNamespace(
        method="POST",
        url=SimpleNamespace(path="/dns/dns-lookup"),
        client=SimpleNamespace(host="192.0.2.1"),
        headers={},
    )
    asyncio.run(middleware.dispatch(request, call_next))
    limited = asyncio.run(middleware.dispatch(request, call_next))
    assert limited.status_code == 429
    assert limited.headers["retry-after"]
    assert limited.headers["x-ratelimit-limit"] == "1"
    assert limited.headers["x-ratelimit-remaining"] == "0"
    assert "Terlalu banyak request" in limited.body.decode()

    # Lewat aplikasi penuh, 429 juga membawa security header karena
    # SecurityHeadersMiddleware adalah lapisan terluar.
    with patch.object(
        ExternalToolRateLimitMiddleware,
        "_check",
        return_value=(False, 0, 30),
    ):
        response = client.post(
            "/dns/dns-lookup", data={"target": "example.com"}
        )
    assert response.status_code == 429
    assert response.headers["retry-after"] == "30"
    assert_security_headers(response)


def test_docs_and_openapi_are_disabled():
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404, path


def _requirement_lines(name):
    lines = []
    for raw in (PROJECT_ROOT / name).read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            lines.append(line)
    return lines


def test_requirements_are_fully_pinned_without_dnspython():
    for name in ("requirements.txt", "requirements-dev.txt"):
        for line in _requirement_lines(name):
            if line.startswith("-r "):
                continue
            assert re.fullmatch(r"[A-Za-z0-9_.\-]+(\[[^\]]+\])?==[^\s]+", line), (
                name,
                line,
            )
    runtime = _requirement_lines("requirements.txt")
    assert not any(line.lower().startswith("dnspython") for line in runtime)
    assert any(line.startswith("pytest==") for line in _requirement_lines("requirements-dev.txt"))


def test_no_module_imports_dnspython():
    """dnspython boleh absen dari requirements karena tidak dipakai.

    Reverse DNS/Subdomain Finder sudah memakai DoH direct; bila suatu
    hari ada yang mengimpor dns lagi, test ini gagal dan dependensinya
    harus ditambahkan kembali secara sadar.
    """
    offenders = []
    for path in PROJECT_ROOT.rglob("*.py"):
        if "tests" in path.parts:
            continue
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            if any(name == "dns" or name.startswith("dns.") for name in names):
                offenders.append(str(path.relative_to(PROJECT_ROOT)))
    assert offenders == []


def test_ci_workflow_runs_full_suite_with_minimal_permissions():
    workflow_path = PROJECT_ROOT / ".github" / "workflows" / "ci.yml"
    if not workflow_path.exists():
        # GitHub App Muse belum punya izin "workflows", jadi file ini
        # ditambahkan manual oleh pemilik repo. Begitu file-nya ada,
        # test ini aktif dan mengunci isi workflow-nya.
        pytest.skip("ci.yml belum ditambahkan (izin workflows GitHub App)")
    workflow = workflow_path.read_text()
    assert "permissions:\n  contents: read" in workflow
    assert 'python-version: "3.12"' in workflow
    assert "requirements-dev.txt" in workflow
    assert "python -m pytest -q" in workflow
    assert "pull_request:" in workflow


def test_error_response_falls_back_to_plain_text_without_scope():
    request = SimpleNamespace(
        url=SimpleNamespace(path="/dns/dns-lookup"), headers={}
    )
    response = error_response(request, 429, headers={"Retry-After": "5"})
    assert response.status_code == 429
    assert response.headers["retry-after"] == "5"
    assert "Terlalu banyak request" in response.body.decode()
