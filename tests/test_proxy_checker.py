import pytest
from fastapi.testclient import TestClient
from main import app
from tools.proxy.proxy_checker.service_proxy_checker import cek_proxy

client = TestClient(app)

def test_proxy_checker_page():
    response = client.get("/proxy/proxy-checker")
    assert response.status_code == 200
    assert "Cek Proxy" in response.text

def test_service_empty_proxy():
    with pytest.raises(ValueError):
        cek_proxy("")
