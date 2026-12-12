import socket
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


def test_hostname_resolving_to_private_proxy_is_blocked():
    hasil_dns = [
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            ("192.168.1.10", 8080),
        )
    ]
    with patch.object(
        service_proxy_checker.socket, "getaddrinfo", return_value=hasil_dns
    ):
        with pytest.raises(ValueError, match="diblokir"):
            cek_proxy("proxy.example.com:8080")


def test_credentials_are_used_for_connection_but_masked_in_result():
    captured = {}

    def fake_fetch(target_url, proto, connect_host, port, username, password, hostname):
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
    hasil_dns = [
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            ("8.8.8.8", 8080),
        )
    ]
    captured = {}

    def fake_fetch(target_url, proto, connect_host, port, username, password, hostname):
        captured["connect_host"] = connect_host
        captured["hostname"] = hostname
        return 200, '{"origin": "8.8.8.8"}'

    with patch.object(
        service_proxy_checker.socket, "getaddrinfo", return_value=hasil_dns
    ) as mock_dns, patch.object(
        service_proxy_checker, "_fetch_via_http_proxy", side_effect=fake_fetch
    ):
        hasil = cek_proxy("proxy.example.com:8080")

    assert hasil["status"] == "Aktif"
    assert hasil["proxy"] == "http://proxy.example.com:8080"
    assert captured == {
        "connect_host": "8.8.8.8",
        "hostname": "proxy.example.com",
    }
    mock_dns.assert_called_once()


def test_hostname_proxy_falls_back_to_second_validated_ip():
    hasil_dns = [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 8080)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.4.4", 8080)),
    ]
    attempts = []

    def fake_fetch(target_url, proto, connect_host, port, username, password, hostname):
        attempts.append(connect_host)
        if connect_host == "8.8.8.8":
            raise ConnectionError("IP pertama gagal")
        return 200, '{"origin": "8.8.4.4"}'

    with patch.object(
        service_proxy_checker.socket, "getaddrinfo", return_value=hasil_dns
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
