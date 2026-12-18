"""Test tool Web: SSL Certificate Checker + HTTP Header Checker.

Semua DNS/socket/TLS/HTTP dimock; tidak ada akses internet. Fokusnya
keamanan SSRF/fake-IP, parsing sertifikat/header, dan redirect manual.
"""

import ipaddress
import socket
import ssl
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from config import scan_tools
from external_limits import Deadline
from main import app
from rate_limit import EXTERNAL_PATHS
from tools.Web.http_header_checker.service import (
    check_http_headers,
    mask_set_cookie,
    parse_header_block,
    security_summary,
)
from tools.Web.ssl_certificate_checker.service import (
    check_ssl_certificate,
    hostname_matches,
    parse_certificate_der,
)
from tools.Web.web_common import (
    WebTargetError,
    parse_http_url,
    parse_ssl_target,
    resolve_public_ips,
)


client = TestClient(app)
NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _make_cert(
    *,
    subject="example.com",
    issuer=None,
    san_dns=("example.com", "www.example.com"),
    san_ips=(),
    not_before=None,
    not_after=None,
    issuer_key=None,
):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer or subject))
        .public_key(key.public_key())
        .serial_number(0x1234ABCD)
        .not_valid_before(not_before or NOW - timedelta(days=10))
        .not_valid_after(not_after or NOW + timedelta(days=90))
    )
    san = [x509.DNSName(name) for name in san_dns]
    san.extend(x509.IPAddress(ipaddress.ip_address(ip)) for ip in san_ips)
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san), critical=False
        )
    cert = builder.sign(issuer_key or key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER), key


def _doh_result(records):
    return {"success": True, "status": "NOERROR", "records": records}


def _lookup_from(mapping):
    def lookup(host, record_type, deadline=None):
        records = []
        for owner, found_type, data in mapping.get(host, []):
            if found_type == record_type or found_type == "CNAME":
                records.append(
                    {"name": owner, "type": found_type, "data": data}
                )
        return _doh_result(records)

    return lookup


PUBLIC_LOOKUP = _lookup_from({
    "example.com": [
        ("example.com", "A", "93.184.216.34"),
        ("example.com", "AAAA", "2606:2800:220:1:248:1893:25c8:1946"),
    ],
    "www.example.com": [("www.example.com", "A", "93.184.216.35")],
    "alias.example.com": [
        ("alias.example.com", "CNAME", "example.com."),
    ],
})


def test_parse_ssl_target_normalisasi_dan_penolakan():
    assert parse_ssl_target("EXAMPLE.com.")["host"] == "example.com"
    assert parse_ssl_target("https://example.com/path?q=1#frag")["port"] == 443
    assert parse_ssl_target("example.com:443")["host"] == "example.com"
    assert parse_ssl_target("[2606:4700:4700::1111]:443")["host"] == "2606:4700:4700::1111"
    idna = parse_ssl_target("münchen.de")
    assert idna["host"] == "xn--mnchen-3ya.de"
    assert idna["host_display"] == "münchen.de"

    for raw in (
        "http://example.com",
        "https://user:pass@example.com",
        "example.com:8443",
        "ftp://example.com",
        "localhost",
        "x" * 2049,
    ):
        with pytest.raises(WebTargetError):
            parse_ssl_target(raw)


def test_parse_http_url_default_path_query_dan_penolakan():
    parsed = parse_http_url("example.com/path?x=1#frag")
    assert parsed["url"] == "https://example.com/path?x=1"
    assert parsed["port"] == 443
    assert parse_http_url("http://example.com:80/a")["url"] == "http://example.com/a"
    assert parse_http_url("https://münchen.de/ü")["host"] == "xn--mnchen-3ya.de"

    for raw in (
        "https://example.com:8443/",
        "http://example.com:443/",
        "https://user:pass@example.com/",
        "ftp://example.com/",
        "https://127.0.0.1:443/%zz",
    ):
        with pytest.raises(WebTargetError):
            parse_http_url(raw)


def test_resolve_doh_cname_dan_blokir_campuran_private():
    ips = resolve_public_ips(
        "alias.example.com", Deadline(5), lookup=PUBLIC_LOOKUP
    )
    assert ips[0] == "93.184.216.34"

    mixed = _lookup_from({
        "example.com": [
            ("example.com", "A", "93.184.216.34"),
            ("example.com", "AAAA", "::1"),
        ]
    })
    with pytest.raises(WebTargetError, match="diblokir"):
        resolve_public_ips("example.com", Deadline(5), lookup=mixed)

    for literal in ("127.0.0.1", "10.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "198.18.0.1"):
        with pytest.raises(WebTargetError, match="diblokir"):
            resolve_public_ips(literal, Deadline(5), lookup=PUBLIC_LOOKUP)


class FakeSocket:
    def __init__(self, chunks=()):
        self.chunks = list(chunks)
        self.sent = b""
        self.closed = False
        self.timeout = None

    def settimeout(self, value):
        self.timeout = value

    def sendall(self, data):
        self.sent += data

    def recv(self, _size):
        if not self.chunks:
            return b""
        chunk = self.chunks.pop(0)
        if isinstance(chunk, Exception):
            raise chunk
        return chunk

    def close(self):
        self.closed = True


class FakeTLS(FakeSocket):
    def __init__(self, der):
        super().__init__()
        self.der = der

    def getpeercert(self, binary_form=False):
        assert binary_form is True
        return self.der

    def version(self):
        return "TLSv1.3"

    def cipher(self):
        return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    def selected_alpn_protocol(self):
        return "h2"


def _ssl_harness(der, *, verify_error=None):
    calls = {"connect": [], "wrap": []}

    def connect(ip, port, deadline):
        calls["connect"].append((ip, port))
        return FakeSocket()

    def wrap(sock, host, deadline, context):
        calls["wrap"].append((host, context))
        if context == "verified" and verify_error is not None:
            raise verify_error
        return FakeTLS(der)

    return calls, connect, wrap


def test_ssl_valid_pinned_ip_sni_dan_detail():
    der, _key = _make_cert(issuer="Test CA")
    calls, connect, wrap = _ssl_harness(der)
    result = check_ssl_certificate(
        "https://example.com/path",
        lookup=PUBLIC_LOOKUP,
        connect=connect,
        wrap=wrap,
        inspection_context=lambda: "inspection",
        verified_context=lambda: "verified",
        now=NOW,
    )
    assert result["status"] == "Valid"
    assert result["connected_ip"] == "93.184.216.34"
    assert calls["connect"] == [
        ("93.184.216.34", 443),
        ("93.184.216.34", 443),
    ]
    assert calls["wrap"] == [
        ("example.com", "inspection"),
        ("example.com", "verified"),
    ]
    cert = result["certificate"]
    assert cert["san_dns"] == ["example.com", "www.example.com"]
    assert cert["days_left"] == 90
    assert cert["serial_hex"] == "1234ABCD"
    assert len(cert["fingerprint_sha256"].split(":")) == 32
    assert cert["public_key"] == "RSA 2048 bit"
    assert "WIB" in cert["not_after"]["wib"]


@pytest.mark.parametrize(
    ("kwargs", "problem"),
    [
        ({"not_after": NOW - timedelta(days=1)}, "kedaluwarsa"),
        ({"san_dns": ("other.example",)}, "tidak cocok"),
        ({}, "self-signed"),
    ],
)
def test_ssl_bermasalah_tetap_menampilkan_detail(kwargs, problem):
    issuer = None if problem == "self-signed" else "Test CA"
    der, _key = _make_cert(issuer=issuer, **kwargs)
    _calls, connect, wrap = _ssl_harness(
        der,
        verify_error=ssl.SSLCertVerificationError("certificate verify failed"),
    )
    result = check_ssl_certificate(
        "example.com",
        lookup=PUBLIC_LOOKUP,
        connect=connect,
        wrap=wrap,
        inspection_context=lambda: "inspection",
        verified_context=lambda: "verified",
        now=NOW,
    )
    assert result["status"] == "Bermasalah"
    assert any(problem in item for item in result["problems"])
    assert result["certificate"]["subject"]


def test_ssl_ip_literal_san_ip_dan_wildcard():
    assert hostname_matches("www.example.com", ["*.example.com"], [])
    assert not hostname_matches("a.b.example.com", ["*.example.com"], [])
    assert hostname_matches("1.1.1.1", [], ["1.1.1.1"])
    der, _key = _make_cert(
        subject="1.1.1.1", issuer="Test CA", san_dns=(), san_ips=("1.1.1.1",)
    )
    info = parse_certificate_der(der, "1.1.1.1", now=NOW)
    assert info["hostname_matches"] is True
    assert info["san_ip"] == ["1.1.1.1"]


def _http_harness(responses):
    """responses: antrean bytes per koneksi, urut."""
    queue = list(responses)
    calls = {"connect": [], "wrap": [], "sockets": []}

    def connect(ip, port, deadline):
        calls["connect"].append((ip, port))
        sock = FakeSocket([queue.pop(0)])
        calls["sockets"].append(sock)
        return sock

    def wrap(sock, host, deadline, context):
        calls["wrap"].append((host, context))
        return sock

    return calls, connect, wrap


def test_http_header_duplikat_cookie_dan_ringkasan():
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: nginx/1.24.0\r\n"
        b"Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
        b"Content-Security-Policy-Report-Only: default-src 'self'\r\n"
        b"X-Content-Type-Options: nosniff\r\n"
        b"X-Frame-Options: SAMEORIGIN\r\n"
        b"Set-Cookie: session=rahasia; Path=/; Secure; HttpOnly; SameSite=Lax\r\n"
        b"Set-Cookie: pref=abc; Path=/\r\n"
        b"X-Dup: satu\r\nX-Dup: dua\r\n\r\nbody besar tidak dibaca"
    )
    calls, connect, wrap = _http_harness([response])
    result = check_http_headers(
        "example.com/path?x=1",
        lookup=PUBLIC_LOOKUP,
        connect=connect,
        wrap=wrap,
        verified_context=lambda: "verified",
    )
    assert result["final"]["status_code"] == 200
    assert calls["connect"] == [("93.184.216.34", 443)]
    assert calls["wrap"] == [("example.com", "verified")]
    sent = calls["sockets"][0].sent.decode("ascii")
    assert sent.startswith("GET /path?x=1 HTTP/1.1\r\nHost: example.com\r\n")
    assert "Accept-Encoding: identity" in sent
    shown = [item["value"] for item in result["final"]["headers_display"]]
    assert not any("rahasia" in value or "pref=abc" in value for value in shown)
    assert "session=***; Path=/; Secure; HttpOnly; SameSite=Lax" in shown
    assert [v for k, v in result["final"]["headers"] if k == "X-Dup"] == ["satu", "dua"]
    summary = {item["name"]: item for item in result["security_summary"]}
    assert summary["HSTS"]["status"] == "Ada"
    assert summary["Content-Security-Policy"]["status"] == "Perlu dicek"
    assert summary["Cookie flags"]["status"] == "Perlu dicek"
    assert summary["Info server"]["status"] == "Perlu dicek"


def test_http_redirect_relatif_absolut_loop_dan_private():
    calls, connect, wrap = _http_harness([
        b"HTTP/1.1 301 Moved Permanently\r\nLocation: /baru\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
    ])
    result = check_http_headers(
        "https://example.com/lama",
        lookup=PUBLIC_LOOKUP,
        connect=connect,
        wrap=wrap,
        verified_context=lambda: "verified",
    )
    assert result["final_url"] == "https://example.com/baru"
    assert result["redirect_count"] == 1

    _calls, connect, wrap = _http_harness([
        b"HTTP/1.1 302 Found\r\nLocation: https://example.com/lama\r\n\r\n",
    ])
    result = check_http_headers(
        "https://example.com/lama",
        lookup=PUBLIC_LOOKUP,
        connect=connect,
        wrap=wrap,
        verified_context=lambda: "verified",
    )
    assert "melingkar" in result["error"]
    assert len(result["hops"]) == 1

    _calls, connect, wrap = _http_harness([
        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/admin\r\n\r\n",
    ])
    result = check_http_headers(
        "https://example.com/lama",
        lookup=PUBLIC_LOOKUP,
        connect=connect,
        wrap=wrap,
        verified_context=lambda: "verified",
    )
    assert "Redirect tidak diikuti" in result["error"]
    assert "diblokir" in result["error"]
    assert len(result["hops"]) == 1


def test_http_status_error_tetap_informatif_dan_cap_header():
    _calls, connect, wrap = _http_harness([
        b"HTTP/1.1 404 Not Found\r\nServer: cloudflare\r\n\r\n",
    ])
    result = check_http_headers(
        "http://example.com/tidak-ada",
        lookup=PUBLIC_LOOKUP,
        connect=connect,
        wrap=wrap,
        verified_context=lambda: "verified",
    )
    assert result["final"]["status_code"] == 404
    assert result["final"]["reason"] == "Not Found"

    with pytest.raises(WebTargetError, match="terlalu besar"):
        parse_header_block(b"HTTP/1.1 200 OK\r\nX-Besar: " + b"a" * 70000)
    with pytest.raises(WebTargetError, match="yang valid"):
        parse_header_block(b"BUKAN HTTP\r\n\r\n")


def test_http_timeout_dan_cookie_mask():
    def connect(ip, port, deadline):
        return FakeSocket([socket.timeout("lama")])

    with pytest.raises(WebTargetError, match="Batas waktu"):
        check_http_headers(
            "http://example.com/",
            lookup=PUBLIC_LOOKUP,
            connect=connect,
            wrap=lambda sock, host, deadline, context: sock,
            verified_context=lambda: "verified",
        )
    assert mask_set_cookie("a=secret; Secure; Custom=tetap") == "a=***; Secure; Custom"


def test_security_summary_hsts_http_dan_tanpa_skor():
    summary = security_summary("http", [("Strict-Transport-Security", "max-age=10")])
    hsts = next(item for item in summary if item["name"] == "HSTS")
    assert hsts["status"] == "Perlu dicek"
    assert all(item["status"] in {"Ada", "Tidak ada", "Perlu dicek"} for item in summary)


def test_sidebar_web_setelah_proxy_urutan_ikon_dan_rate_limit():
    sidebar, _routers = scan_tools()
    parents = sidebar[0]["parents"]
    assert [parent["parent"] for parent in parents] == ["IP", "DNS", "Proxy", "Web"]
    web = parents[-1]["menus"]
    assert [item["url"] for item in web] == [
        "/web/ssl-certificate-checker",
        "/web/http-header-checker",
    ]
    assert [item["icon"] for item in web] == ["lock", "list"]
    assert "/web/ssl-certificate-checker" in EXTERNAL_PATHS
    assert "/web/http-header-checker" in EXTERNAL_PATHS

    for path, title in (
        ("/web/ssl-certificate-checker", "SSL Certificate Checker"),
        ("/web/http-header-checker", "HTTP Header Checker"),
    ):
        response = client.get(path)
        assert response.status_code == 200
        assert title in response.text
