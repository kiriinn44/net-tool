from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from main import app
from tools.proxy.proxy_checker import service_proxy_checker
from tools.proxy.proxy_checker.service_proxy_checker import cek_proxy


client = TestClient(app)


def test_proxy_checker_page():
    response = client.get("/proxy/proxy-checker")
    assert response.status_code == 200
    assert "Cek Proxy" in response.text


def test_service_empty_proxy():
    with pytest.raises(ValueError):
        cek_proxy("")


@pytest.mark.parametrize(
    "proxy",
    [
        "127.0.0.1:8080",
        "10.0.0.1:8080",
        "192.168.1.1:8080",
        "169.254.1.1:8080",
        "[::1]:8080",
        "localhost:8080",
    ],
)
def test_private_proxy_is_blocked_by_default(proxy):
    with pytest.raises(ValueError, match="diblokir"):
        cek_proxy(proxy)


def _doh_result(records, success=True, status="NOERROR - query DNS berhasil."):
    return {
        "resolver": "Cloudflare DNS-over-HTTPS",
        "status": status,
        "success": success,
        "records": records,
    }


def test_hostname_resolving_to_private_proxy_is_blocked():
    def fake_doh(name, record_type, deadline=None):
        if record_type == "A":
            return _doh_result([{"type": "A", "data": "192.168.1.10"}])
        return _doh_result([])

    with patch.object(
        service_proxy_checker, "lookup_via_direct_doh", side_effect=fake_doh
    ):
        with pytest.raises(ValueError, match="diblokir"):
            cek_proxy("proxy.example.com:8080")


def test_credentials_are_used_for_connection_but_masked_in_result():
    captured = {}

    def fake_fetch(target_url, proto, connect_host, port, username, password, hostname, deadline=None):
        captured.update(
            target_url=target_url,
            proto=proto,
            connect_host=connect_host,
            port=port,
            username=username,
            password=password,
            hostname=hostname,
        )
        return 200, '{"origin": "203.0.113.10"}'

    with patch.object(
        service_proxy_checker, "_fetch_via_http_proxy", side_effect=fake_fetch
    ):
        hasil = cek_proxy(
            "8.8.8.8:8080",
            username="user@contoh",
            password="p@ss:word",
        )

    assert captured["connect_host"] == "8.8.8.8"
    assert captured["username"] == "user@contoh"
    assert captured["password"] == "p@ss:word"
    assert hasil["proxy"] == "http://8.8.8.8:8080"
    assert "user@contoh" not in str(hasil)
    assert "p@ss:word" not in str(hasil)


def test_credentials_are_removed_from_error_detail():
    def fake_fetch(*args):
        raise RuntimeError("gagal memakai pengguna rahasia")

    with patch.object(
        service_proxy_checker, "_fetch_via_http_proxy", side_effect=fake_fetch
    ):
        hasil = cek_proxy(
            "8.8.8.8:8080",
            username="pengguna",
            password="rahasia",
        )

    assert hasil["status"] == "Gagal"
    assert "pengguna" not in hasil["detail"]
    assert "rahasia" not in hasil["detail"]


def test_hostname_proxy_connects_to_validated_ip_without_reresolving():
    captured = {}

    def fake_doh(name, record_type, deadline=None):
        assert name == "proxy.example.com"
        if record_type == "A":
            return _doh_result([{"type": "A", "data": "8.8.8.8"}])
        return _doh_result([{"type": "AAAA", "data": "2001:4860:4860::8888"}])

    def fake_fetch(target_url, proto, connect_host, port, username, password, hostname, deadline=None):
        captured["connect_host"] = connect_host
        captured["hostname"] = hostname
        return 200, '{"origin": "8.8.8.8"}'

    with patch.object(
        service_proxy_checker, "lookup_via_direct_doh", side_effect=fake_doh
    ) as mock_doh, patch.object(
        service_proxy_checker, "_fetch_via_http_proxy", side_effect=fake_fetch
    ):
        hasil = cek_proxy("proxy.example.com:8080")

    assert hasil["status"] == "Aktif"
    assert hasil["proxy"] == "http://proxy.example.com:8080"
    assert captured == {
        "connect_host": "8.8.8.8",
        "hostname": "proxy.example.com",
    }
    assert mock_doh.call_count == 2

def test_hostname_proxy_falls_back_to_second_validated_ip():
    attempts = []

    def fake_doh(name, record_type, deadline=None):
        if record_type == "A":
            return _doh_result([
                {"type": "A", "data": "8.8.8.8"},
                {"type": "A", "data": "8.8.4.4"},
            ])
        return _doh_result([])

    def fake_fetch(target_url, proto, connect_host, port, username, password, hostname, deadline=None):
        attempts.append(connect_host)
        if connect_host == "8.8.8.8":
            raise ConnectionError("IP pertama gagal")
        return 200, '{"origin": "8.8.4.4"}'

    with patch.object(
        service_proxy_checker, "lookup_via_direct_doh", side_effect=fake_doh
    ), patch.object(
        service_proxy_checker, "_fetch_via_http_proxy", side_effect=fake_fetch
    ):
        hasil = cek_proxy("proxy.example.com:8080")

    assert hasil["status"] == "Aktif"
    assert attempts == ["8.8.8.8", "8.8.4.4"]

def test_password_is_not_reflected_in_page():
    response = client.post(
        "/proxy/proxy-checker",
        data={
            "proxy_url": "127.0.0.1:8080",
            "proto": "http",
            "username": "pengguna",
            "password": "password-sangat-rahasia",
        },
    )

    assert response.status_code == 200
    assert "password-sangat-rahasia" not in response.text


def test_private_proxy_can_be_allowed_explicitly_for_local_use(monkeypatch):
    monkeypatch.setenv("NET_TOOL_ALLOW_PRIVATE_PROXY", "1")

    with patch.object(
        service_proxy_checker,
        "_fetch_via_http_proxy",
        return_value=(200, '{"origin": "127.0.0.1"}'),
    ):
        hasil = cek_proxy("127.0.0.1:8080")

    assert hasil["status"] == "Aktif"
    assert hasil["proxy"] == "http://127.0.0.1:8080"


def test_socks_response_is_size_limited():
    class FakeSocket:
        def __init__(self):
            self.chunks = [b"x" * 4096] * 20

        def recv(self, size):
            return self.chunks.pop(0)[:size] if self.chunks else b""

    with pytest.raises(ValueError, match="terlalu besar"):
        service_proxy_checker._recv_limited(FakeSocket())


def _two_ip_doh(name, record_type, deadline=None):
    if record_type == "A":
        return _doh_result([
            {"type": "A", "data": "8.8.8.8"},
            {"type": "A", "data": "8.8.4.4"},
        ])
    return _doh_result([])


@pytest.mark.parametrize(
    "body",
    [
        "<html>captive portal</html>",
        "fl=1\nip=bukan-ip\nloc=ID\n",
        '{"origin": "bukan-ip"}',
        '{"origin": "-"}',
        "",
    ],
)
def test_http_200_without_valid_exit_ip_is_not_active(body):
    with patch.object(
        service_proxy_checker,
        "_fetch_via_http_proxy",
        return_value=(200, body),
    ):
        hasil = cek_proxy("8.8.8.8:8080")

    assert hasil["status"] == "Gagal"
    assert hasil["detected_ip"] == "-"
    assert "exit IP yang valid" in hasil["detail"]


def test_trace_body_with_valid_exit_ip_is_active():
    body = "fl=123\nip=203.0.113.10\nloc=ID\n"
    with patch.object(
        service_proxy_checker,
        "_fetch_via_http_proxy",
        return_value=(200, body),
    ):
        hasil = cek_proxy("8.8.8.8:8080")

    assert hasil["status"] == "Aktif"
    assert hasil["detected_ip"] == "203.0.113.10"


@pytest.mark.parametrize("status_code", [407, 502])
def test_falls_back_to_next_validated_ip_on_407_and_502(status_code):
    attempts = []

    def fake_fetch(target_url, proto, connect_host, port, username, password, hostname, deadline=None):
        attempts.append(connect_host)
        if connect_host == "8.8.8.8":
            return status_code, ""
        return 200, "ip=8.8.4.4\n"

    with patch.object(
        service_proxy_checker, "lookup_via_direct_doh", side_effect=_two_ip_doh
    ), patch.object(
        service_proxy_checker, "_fetch_via_http_proxy", side_effect=fake_fetch
    ):
        hasil = cek_proxy("proxy.example.com:8080", username="u", password="p")

    assert hasil["status"] == "Aktif"
    assert attempts == ["8.8.8.8", "8.8.4.4"]


def test_invalid_200_falls_back_to_next_validated_ip():
    attempts = []

    def fake_fetch(target_url, proto, connect_host, port, username, password, hostname, deadline=None):
        attempts.append(connect_host)
        if connect_host == "8.8.8.8":
            return 200, "<html>intercept</html>"
        return 200, "ip=8.8.4.4\n"

    with patch.object(
        service_proxy_checker, "lookup_via_direct_doh", side_effect=_two_ip_doh
    ), patch.object(
        service_proxy_checker, "_fetch_via_http_proxy", side_effect=fake_fetch
    ):
        hasil = cek_proxy("proxy.example.com:8080")

    assert hasil["status"] == "Aktif"
    assert attempts == ["8.8.8.8", "8.8.4.4"]


def test_407_explains_possible_wrong_credentials():
    with patch.object(
        service_proxy_checker,
        "_fetch_via_http_proxy",
        return_value=(407, ""),
    ):
        hasil = cek_proxy("8.8.8.8:8080", username="u", password="rahasia-xyz")

    assert hasil["status"] == "Gagal"
    assert "407" in hasil["detail"]
    assert "username/password salah" in hasil["detail"]
    assert "rahasia-xyz" not in hasil["detail"]


def test_407_without_credentials_says_authentication_required():
    with patch.object(
        service_proxy_checker,
        "_fetch_via_http_proxy",
        return_value=(407, ""),
    ):
        hasil = cek_proxy("8.8.8.8:8080")

    assert "mewajibkan autentikasi" in hasil["detail"]


def test_502_detail_explains_bad_gateway():
    with patch.object(
        service_proxy_checker,
        "_fetch_via_http_proxy",
        return_value=(502, ""),
    ):
        hasil = cek_proxy("8.8.8.8:8080")

    assert "502 Bad Gateway" in hasil["detail"]


def test_latency_timer_starts_before_hostname_resolution():
    calls_at_resolution = []

    def fake_doh(name, record_type, deadline=None):
        calls_at_resolution.append(mock_clock.call_count)
        if record_type == "A":
            return _doh_result([{"type": "A", "data": "8.8.8.8"}])
        return _doh_result([])

    with patch.object(
        service_proxy_checker.time,
        "perf_counter",
        side_effect=[100.0, 100.25],
    ) as mock_clock, patch.object(
        service_proxy_checker, "lookup_via_direct_doh", side_effect=fake_doh
    ), patch.object(
        service_proxy_checker,
        "_fetch_via_http_proxy",
        return_value=(200, "ip=8.8.8.8\n"),
    ):
        hasil = cek_proxy("proxy.example.com:8080")

    # Timer sudah jalan (1 panggilan) sebelum DoH pertama.
    assert calls_at_resolution and calls_at_resolution[0] == 1
    assert hasil["latency_ms"] == 250.0
