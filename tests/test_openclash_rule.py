from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from main import app
from tools.proxy.openclash_rule.service import buat_rule_openclash


client = TestClient(app)


def test_domain_suffix_url_wildcard_dan_fake_ip():
    hasil = buat_rule_openclash(
        "region1.v2.argotunnel.com\n"
        "+.v2.argotunnel.com\n"
        "https://WWW.Example.COM./path?q=1\n"
        "*.contoh.id\n"
        "region1.v2.argotunnel.com\n"
        "# komentar\n\n"
    )

    assert hasil["plain_rules"] == [
        "DOMAIN-SUFFIX,region1.v2.argotunnel.com,Bypass",
        "DOMAIN-SUFFIX,v2.argotunnel.com,Bypass",
        "DOMAIN-SUFFIX,www.example.com,Bypass",
        "DOMAIN-SUFFIX,contoh.id,Bypass",
    ]
    assert hasil["custom_rules"][0] == "- DOMAIN-SUFFIX,region1.v2.argotunnel.com,Bypass"
    assert hasil["fake_ip_filter"] == [
        "+.region1.v2.argotunnel.com",
        "+.v2.argotunnel.com",
        "+.www.example.com",
        "+.contoh.id",
    ]
    assert '- "+.v2.argotunnel.com"' in hasil["fake_ip_yaml"]
    assert any("tidak diubah menjadi domain root" in item for item in hasil["peringatan"])


def test_domain_exact_dan_keyword_tanpa_fake_ip_keyword():
    exact = buat_rule_openclash("example.com", mode_domain="DOMAIN")
    assert exact["plain_rules"] == ["DOMAIN,example.com,Bypass"]
    assert exact["fake_ip_filter"] == ["+.example.com"]

    keyword = buat_rule_openclash("googlevideo\napi", mode_domain="DOMAIN-KEYWORD")
    assert keyword["plain_rules"] == [
        "DOMAIN-KEYWORD,googlevideo,Bypass",
        "DOMAIN-KEYWORD,api,Bypass",
    ]
    assert keyword["fake_ip_filter"] == []
    assert any("sangat umum/pendek" in item for item in keyword["peringatan"])


def test_ip_dan_cidr_ipv4_ipv6_normalisasi():
    hasil = buat_rule_openclash(
        "1.1.1.1\n"
        "2001:db8::1\n"
        "192.168.1.77/24\n"
        "2001:db8:abcd::1/32\n"
        "0.0.0.0/0\n"
    )

    assert hasil["plain_rules"] == [
        "IP-CIDR,1.1.1.1/32,Bypass,no-resolve",
        "IP-CIDR6,2001:db8::1/128,Bypass,no-resolve",
        "IP-CIDR,192.168.1.0/24,Bypass,no-resolve",
        "IP-CIDR6,2001:db8::/32,Bypass,no-resolve",
        "IP-CIDR,0.0.0.0/0,Bypass,no-resolve",
    ]
    assert hasil["fake_ip_filter"] == []
    assert any("host bits" in item for item in hasil["peringatan"])
    assert any("sangat luas" in item for item in hasil["peringatan"])


def test_baris_invalid_campuran_tidak_menggagalkan_yang_valid():
    hasil = buat_rule_openclash("example.com\nbukan domain!\n999.1.1.1\n1.1.1.1")

    assert hasil["plain_rules"] == [
        "DOMAIN-SUFFIX,example.com,Bypass",
        "IP-CIDR,1.1.1.1/32,Bypass,no-resolve",
    ]
    assert [item["baris"] for item in hasil["ditolak"]] == [
        "bukan domain!",
        "999.1.1.1",
    ]


@pytest.mark.parametrize("grup", ["", "Bypass,DIRECT", "Bypass\nMATCH", "-Bypass"])
def test_nama_grup_invalid(grup):
    with pytest.raises(ValueError):
        buat_rule_openclash("example.com", grup=grup)


def test_route_get_dan_post_escape_input():
    halaman = client.get("/proxy/openclash-rule")
    assert halaman.status_code == 200
    assert "OpenClash Rule Generator" in halaman.text
    assert 'value="Bypass"' in halaman.text

    response = client.post(
        "/proxy/openclash-rule",
        data={
            "daftar": "region1.v2.argotunnel.com\n<script>alert(1)</script>",
            "grup": "Bypass",
            "mode_domain": "DOMAIN-SUFFIX",
        },
    )
    assert response.status_code == 200
    assert "- DOMAIN-SUFFIX,region1.v2.argotunnel.com,Bypass" in response.text
    assert "+.region1.v2.argotunnel.com" in response.text
    assert "<script>alert(1)</script>" not in response.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in response.text

def test_layout_form_openclash_rule_rapi_dan_label_terhubung():
    halaman = client.get("/proxy/openclash-rule")
    assert halaman.status_code == 200
    teks = halaman.text

    assert 'class="openclash-rule-form"' in teks
    assert 'class="openclash-rule-field openclash-rule-field-full"' in teks
    assert 'class="openclash-rule-options"' in teks
    assert teks.index('name="daftar"') < teks.index('name="grup"') < teks.index('name="mode_domain"')
    for field_id in (
        "openclash-rule-daftar",
        "openclash-rule-grup",
        "openclash-rule-mode-domain",
    ):
        assert f'for="{field_id}"' in teks
        assert f'id="{field_id}"' in teks

    css = Path("static/style.css").read_text(encoding="utf-8")
    assert ".card form.openclash-rule-form .openclash-rule-options" in css
    assert "grid-template-columns: repeat(2, minmax(0, 1fr))" in css
    assert "@media (max-width: 640px)" in css

