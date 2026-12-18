"""Test Port Checker: parsing, keamanan target, status TCP, dan UI.

Semua resolver/socket dimock; tidak ada akses internet.
"""

import errno
import re
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from config import scan_tools
from external_limits import DeadlineExceeded
from main import app
from rate_limit import HEAVY_PATHS, ExternalToolRateLimitMiddleware
from tools.IP.port_checker import router as port_router
from tools.IP.port_checker.service import (
    PortCheckerError,
    check_ports,
    parse_ports,
)
from tools.Web.web_common import resolve_public_ips


client = TestClient(app)
CSS = Path("static/style.css").read_text(encoding="utf-8")
BASE = Path("templates/base.html").read_text(encoding="utf-8")


class FakeSocket:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def _resolver(ips):
    def resolve(host, deadline):
        return tuple(ips)

    return resolve


def test_parse_ports_preset_manual_range_dedupe_dan_batas():
    assert parse_ports([443, 80, 80], "22, 80, 8000-8002;9000") == (
        22,
        80,
        443,
        8000,
        8001,
        8002,
        9000,
    )
    assert parse_ports([], "", explicit_port=8443) == (8443,)
    assert parse_ports([], "1-20") == tuple(range(1, 21))

    for preset, manual in (
        ([], ""),
        ([12345], ""),
        ([], "0"),
        ([], "65536"),
        ([], "90-80"),
        ([], "1-21"),
        ([], "1-20,22"),
        ([], "abc"),
        ([], "80,,443-"),
        ([], "x" * 257),
    ):
        with pytest.raises(PortCheckerError):
            parse_ports(preset, manual)


def test_target_url_idna_port_eksplisit_dan_penolakan():
    seen_hosts = []
    seen_ports = []

    def resolver(host, deadline):
        seen_hosts.append(host)
        return ("93.184.216.34",)

    def connect(ip, port, deadline, timeout_seconds):
        seen_ports.append((ip, port, timeout_seconds))
        return FakeSocket()

    hasil = check_ports(
        "https://münchen.de:8443/path?q=1",
        [80],
        "",
        resolver=resolver,
        connect=connect,
    )
    assert seen_hosts == ["xn--mnchen-3ya.de"]
    assert hasil["host_display"] == "münchen.de"
    assert hasil["ports"] == (80, 8443)
    assert seen_ports == [
        ("93.184.216.34", 80, 2),
        ("93.184.216.34", 8443, 2),
    ]

    for target in (
        "ftp://example.com",
        "https://user:pass@example.com",
        "user@example.com",
        "localhost",
        "x" * 2049,
    ):
        with pytest.raises(PortCheckerError):
            check_ports(target, [80], "", resolver=resolver, connect=connect)


def test_ip_private_dan_hasil_dns_campuran_diblokir():
    def connect(*args, **kwargs):
        raise AssertionError("socket tidak boleh dibuka untuk target terblokir")

    for target in ("127.0.0.1", "10.0.0.1", "169.254.1.1", "198.18.0.1"):
        with pytest.raises(PortCheckerError, match="diblokir"):
            check_ports(target, [80], "", connect=connect)

    def mixed_lookup(host, record_type, deadline=None):
        records = []
        if record_type == "A":
            records = [
                {"name": host, "type": "A", "data": "93.184.216.34"},
                {"name": host, "type": "A", "data": "192.168.1.1"},
            ]
        return {"success": True, "status": "NOERROR", "records": records}

    def mixed_resolver(host, deadline):
        return resolve_public_ips(host, deadline, lookup=mixed_lookup)

    with pytest.raises(PortCheckerError, match="diblokir"):
        check_ports(
            "example.com", [80], "", resolver=mixed_resolver, connect=connect
        )


def test_status_tcp_latensi_layanan_dan_socket_ditutup():
    sockets = []

    def connect(ip, port, deadline, timeout_seconds):
        assert ip == "93.184.216.34"
        assert timeout_seconds == 2
        if port == 80:
            sock = FakeSocket()
            sockets.append(sock)
            return sock
        if port == 443:
            raise ConnectionRefusedError("refused")
        if port == 22:
            raise TimeoutError("timeout")
        if port == 25:
            raise OSError(errno.EHOSTUNREACH, "host unreachable")
        if port == 587:
            raise OSError(errno.ENETUNREACH, "network unreachable")
        if port == 465:
            raise OSError(errno.ETIMEDOUT, "timed out")
        raise OSError(errno.EACCES, "denied")

    hasil = check_ports(
        "example.com",
        [],
        "80,443,22,25,587,465,12345",
        resolver=_resolver(["93.184.216.34"]),
        connect=connect,
    )
    rows = {row["port"]: row for row in hasil["rows"]}
    assert rows[80]["status_label"] == "Terbuka"
    assert rows[80]["service"] == "HTTP"
    assert rows[443]["status_label"] == "Tertutup"
    assert rows[443]["service"] == "HTTPS"
    assert rows[22]["status"] == "timeout"
    assert rows[22]["status_label"] == "Timeout / tidak merespons"
    assert rows[465]["status"] == "timeout"
    assert rows[465]["status_label"] == "Timeout / tidak merespons"
    assert rows[25]["status"] == "unreachable"
    assert rows[25]["status_label"] == "Tidak terjangkau"
    assert rows[587]["status"] == "unreachable"
    assert rows[587]["status_label"] == "Tidak terjangkau"
    assert rows[12345]["status_label"] == "Error"
    assert rows[12345]["service"] == "Tidak dikenal"
    assert all(isinstance(row["latency_ms"], int) for row in rows.values())
    assert hasil["open_count"] == 1
    assert hasil["total_count"] == 7
    assert sockets and sockets[0].closed is True


def test_label_latensi_di_bawah_satu_ms_dan_normal():
    now = [100.0]

    def connect(ip, port, deadline, timeout_seconds):
        now[0] += 0.0004 if port == 80 else 0.0124
        return FakeSocket()

    hasil = check_ports(
        "example.com",
        [80, 443],
        "",
        resolver=_resolver(["93.184.216.34"]),
        connect=connect,
        clock=lambda: now[0],
        max_concurrency=1,
    )
    rows = {row["port"]: row for row in hasil["rows"]}
    assert rows[80]["latency_ms"] == 0
    assert rows[80]["latency_label"] == "<1 ms"
    assert rows[443]["latency_ms"] == 12
    assert rows[443]["latency_label"] == "12 ms"


def test_banyak_ip_cap_percobaan_dan_transparansi():
    ips = [f"93.184.216.{number}" for number in range(34, 40)]
    calls = []

    def connect(ip, port, deadline, timeout_seconds):
        calls.append((ip, port))
        return FakeSocket()

    hasil = check_ports(
        "example.com",
        [],
        "1-20",
        resolver=_resolver(ips),
        connect=connect,
    )
    assert hasil["checked_ips"] == tuple(ips[:2])
    assert hasil["unchecked_ips"] == tuple(ips[2:])
    assert hasil["total_count"] == 40
    assert len(calls) == 40
    assert [row["ip"] for row in hasil["rows"]] == [ips[0]] * 20 + [ips[1]] * 20

    hasil = check_ports(
        "example.com",
        [80, 443],
        "",
        resolver=_resolver(ips),
        connect=connect,
    )
    assert hasil["checked_ips"] == tuple(ips[:4])
    assert hasil["unchecked_ips"] == tuple(ips[4:])
    assert hasil["total_count"] == 8


def test_konkurensi_terbatas_dan_deadline():
    active = 0
    max_active = 0
    lock = threading.Lock()

    def connect(ip, port, deadline, timeout_seconds):
        nonlocal active, max_active
        with lock:
            active += 1
            max_active = max(max_active, active)
        time.sleep(0.02)
        with lock:
            active -= 1
        return FakeSocket()

    hasil = check_ports(
        "example.com",
        [],
        "1-20",
        resolver=_resolver(["93.184.216.34"]),
        connect=connect,
    )
    assert hasil["total_count"] == 20
    assert 1 < max_active <= 10

    now = [100.0]

    def advancing_connect(ip, port, deadline, timeout_seconds):
        now[0] += 16
        deadline.check()
        return FakeSocket()

    hasil = check_ports(
        "example.com",
        [80],
        "",
        resolver=_resolver(["93.184.216.34"]),
        connect=advancing_connect,
        clock=lambda: now[0],
    )
    assert hasil["rows"][0]["status"] == "timeout"

    def deadline_connect(ip, port, deadline, timeout_seconds):
        raise DeadlineExceeded("habis")

    hasil = check_ports(
        "example.com",
        [80],
        "",
        resolver=_resolver(["93.184.216.34"]),
        connect=deadline_connect,
    )
    assert hasil["rows"][0]["status_label"] == "Timeout / tidak merespons"


def test_rate_limit_heavy_sidebar_urutan_dan_ikon():
    assert "/ip/port-checker" in HEAVY_PATHS
    middleware = ExternalToolRateLimitMiddleware(app)
    assert middleware._group_for_path("/ip/port-checker") == "heavy"

    sidebar, _ = scan_tools()
    parents = {
        parent["parent"]: parent["menus"]
        for group in sidebar
        for parent in group["parents"]
    }
    assert [item["url"] for item in parents["IP"]][-1] == "/ip/port-checker"
    port_item = parents["IP"][-1]
    assert port_item["nama"] == "Port Checker"
    assert port_item["icon"] == "plug"
    assert port_item["order"] == 8


def test_halaman_get_default_dan_post_render(monkeypatch):
    halaman = client.get("/ip/port-checker")
    assert halaman.status_code == 200
    assert "Port Checker" in halaman.text
    assert 'value="80" checked' in halaman.text
    assert 'value="443" checked' in halaman.text
    assert 'value="22" checked' not in halaman.text
    assert 'maxlength="2048"' in halaman.text
    assert 'maxlength="256"' in halaman.text

    def fake_check(target, preset_ports, manual_ports):
        assert target == "example.com"
        assert preset_ports == [80, 443]
        assert manual_ports == "22"
        return {
            "host_display": "example.com",
            "open_count": 1,
            "total_count": 3,
            "resolved_ips": ("93.184.216.34",),
            "checked_ips": ("93.184.216.34",),
            "unchecked_ips": (),
            "elapsed_ms": 12,
            "rows": [
                {
                    "ip": "93.184.216.34",
                    "port": 80,
                    "service": "HTTP",
                    "status": "open",
                    "status_label": "Terbuka",
                    "latency_ms": 3,
                    "latency_label": "3 ms",
                },
                {
                    "ip": "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
                    "port": 443,
                    "service": "HTTPS",
                    "status": "unreachable",
                    "status_label": "Tidak terjangkau",
                    "latency_ms": 0,
                    "latency_label": "<1 ms",
                },
            ],
        }

    monkeypatch.setattr(port_router, "check_ports", fake_check)
    hasil = client.post(
        "/ip/port-checker",
        data={
            "target": "example.com",
            "preset_ports": ["80", "443"],
            "manual_ports": "22",
        },
    )
    assert hasil.status_code == 200
    assert "1 terbuka dari 3 percobaan" in hasil.text
    assert "80/tcp" in hasil.text
    assert "port-status-unreachable" in hasil.text
    assert "Tidak terjangkau" in hasil.text
    assert "&lt;1 ms" in hasil.text
    assert "0 ms" not in hasil.text
    assert "routing/egress dari server NET-TOOL" in hasil.text
    assert "bukan bukti port tertutup atau filtered" in hasil.text
    assert "bukan dari jaringan pengunjung" in hasil.text
    assert ".port-status-unreachable" in CSS


def test_label_sidebar_panjang_wrap_dan_default_lebar():
    match = re.search(r"\.sidebar details a \{([^}]*)\}", CSS)
    assert match
    assert "white-space: normal" in match.group(1)
    assert "text-overflow: ellipsis" not in match.group(1)

    match = re.search(r"\.sidebar details a \.sidebar-label \{([^}]*)\}", CSS)
    assert match
    label_rule = match.group(1)
    assert "white-space: normal" in label_rule
    assert "overflow: visible" in label_rule
    assert "text-overflow: clip" in label_rule
    assert "line-height: 1.25" in label_rule

    # Ikon tetap slot tetap; collapsed tetap menyembunyikan label.
    assert "flex: 0 0 22px" in CSS
    assert ".layout.is-collapsed .sidebar-label" in CSS
    assert "display: none" in CSS.split(
        ".layout.is-collapsed .sidebar-label", 1
    )[1].split("}", 1)[0]
    assert "var defaultWidth = 280;" in BASE

    halaman = client.get("/proxy/openclash-rule")
    for nama in (
        "OpenClash Rule Generator",
        "SSL Certificate Checker",
        "HTTP Header Checker",
        "Port Checker",
    ):
        assert f'aria-label="{nama}"' in halaman.text
        assert f'<span class="sidebar-label">{nama}</span>' in halaman.text
