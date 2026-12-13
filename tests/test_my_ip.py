# KTP test_my_ip.py | Tes tool My Public IP | tests/test_my_ip.py
# File apa: Tes pemilihan sumber IP dan halaman My Public IP.
# Fungsi: Memastikan header, remote address, fallback, dan klasifikasi bekerja.
# Route: Tes GET /ip/my-ip; jalankan python -m unittest discover -s tests.
# Konsep: TestClient lokal, tanpa akses internet.
# Kalau error: Tes gagal menunjukkan sumber atau klasifikasi IP yang keliru.
# Kapan edit: Tambah regresi untuk perubahan tool My Public IP.
# File berhubungan: tools/IP/my_ip/, main.py.
import ipaddress
import os
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from main import app
from tools.IP.my_ip import service as my_ip_service
from tools.IP.my_ip.service import (
    asn_dari_ip,
    detail_ip_dari_provider,
    deteksi_ip_pengguna,
    info_ip_pengguna,
)


class MyPublicIpTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_uses_forwarded_ip_when_remote_is_private(self):
        ip, source = deteksi_ip_pengguna(
            {"x-forwarded-for": "1.1.1.1, 8.8.8.8"},
            "127.0.0.1",
            trusted=True,
        )

        self.assertEqual(str(ip), "8.8.8.8")
        self.assertEqual(source, "X-Forwarded-For")

    def test_uses_public_remote_address_over_untrusted_forwarded_header(self):
        ip, source = deteksi_ip_pengguna(
            {"x-forwarded-for": "1.1.1.1"}, "8.8.8.8", trusted=False
        )

        self.assertEqual(str(ip), "8.8.8.8")
        self.assertEqual(source, "Remote address")

    def test_falls_back_to_remote_address_if_forwarded_header_is_invalid(self):
        result = info_ip_pengguna(
            {"x-forwarded-for": "not-an-ip"},
            "192.168.1.20",
            trusted=True,
        )

        self.assertEqual(result["ip"], "192.168.1.20")
        self.assertEqual(result["versi"], "IPv4")
        self.assertEqual(result["jenis"], "Private")

    def test_returns_no_result_if_both_sources_are_invalid(self):
        self.assertIsNone(
            info_ip_pengguna(
                {"x-forwarded-for": "invalid"}, "unknown", trusted=True
            )
        )

    def test_country_comes_from_cloudflare_header(self):
        result = info_ip_pengguna(
            {
                "cf-connecting-ip": "103.13.207.70",
                "cf-ipcountry": "ID",
            },
            "127.0.0.1",
            trusted=True,
            detail_lookup=lambda ip: {
                "isp": "PT. Dewa Media Teknologi",
                "layanan": "Data Center/Transit atau Proxy/VPN",
                "kota": "Singapore",
                "region": "Singapore",
                "negara_provider": "Singapura (SG) 🇸🇬",
                "asn": "AS7713 — PT Telekomunikasi Indonesia",
            },
        )

        self.assertEqual(result["negara"], "Singapura (SG) 🇸🇬")
        self.assertEqual(
            result["asn"], "AS7713 — PT Telekomunikasi Indonesia"
        )

    def test_country_header_is_ignored_without_cloudflare_ip(self):
        result = info_ip_pengguna(
            {"cf-ipcountry": "ID"},
            "8.8.8.8",
            trusted=False,
            detail_lookup=lambda ip: {
                "isp": "Google LLC",
                "layanan": "Data Center/Transit atau Proxy/VPN",
                "kota": "Mountain View",
                "region": "California",
                "negara_provider": "Tidak diketahui",
                "asn": "AS15169 — Google LLC",
            },
        )

        self.assertEqual(result["negara"], "Tidak diketahui")

    def test_asn_lookup_uses_ripestat_and_holder(self):
        my_ip_service._detail_cache.clear()
        responses = [
            {"data": {"asns": ["15169"], "prefix": "8.8.8.0/24"}},
            {"data": {"holder": "GOOGLE - Google LLC"}},
        ]
        with patch.object(
            my_ip_service,
            "_ambil_json_detail",
            side_effect=responses,
        ) as ambil:
            result = asn_dari_ip(ipaddress.ip_address("8.8.8.8"))
        self.assertEqual(result, "AS15169 — GOOGLE - Google LLC")
        self.assertEqual(ambil.call_count, 2)

    def test_asn_lookup_skips_private_ip(self):
        with patch.object(
            my_ip_service, "_ambil_json_detail"
        ) as ambil:
            result = asn_dari_ip(ipaddress.ip_address("192.168.1.20"))

        self.assertEqual(result, "Tidak diketahui")
        ambil.assert_not_called()

    def test_detail_lookup_maps_provider_fields_and_caches(self):
        my_ip_service._detail_cache.clear()
        response = {
            "countryName": "Singapore",
            "countryCode": "SG",
            "cityName": "Singapore",
            "regionName": "Singapore",
            "asn": "7713",
            "asnOrganization": "PT. Dewa Media Teknologi",
            "isProxy": True,
        }
        with patch.object(
            my_ip_service,
            "_ambil_json_detail",
            return_value=response,
        ) as ambil:
            result = detail_ip_dari_provider(
                ipaddress.ip_address("103.13.207.70")
            )
            cached = detail_ip_dari_provider(
                ipaddress.ip_address("103.13.207.70")
            )

        self.assertEqual(result["isp"], "PT. Dewa Media Teknologi")
        self.assertEqual(
            result["layanan"], "Data Center/Transit atau Proxy/VPN"
        )
        self.assertEqual(result["kota"], "Singapore")
        self.assertEqual(result["region"], "Singapore")
        self.assertEqual(result["negara_provider"], "Singapura (SG) 🇸🇬")
        self.assertEqual(
            result["asn"], "AS7713 — PT. Dewa Media Teknologi"
        )
        self.assertEqual(cached, result)
        ambil.assert_called_once()

    def test_route_is_listed_on_home_and_renders_detected_ip(self):
        with patch.dict(
            os.environ, {"NET_TOOL_TRUST_PROXY_HEADERS": "1"}
        ), patch.object(
            my_ip_service,
            "detail_ip_dari_provider",
            return_value={
                "isp": "Google LLC",
                "layanan": "Data Center/Transit atau Proxy/VPN",
                "kota": "Mountain View",
                "region": "California",
                "negara_provider": "Amerika Serikat (US) 🇺🇸",
                "asn": "AS15169 — GOOGLE - Google LLC",
            },
        ):
            response = self.client.get(
                "/ip/my-ip",
                headers={
                    "CF-Connecting-IP": "8.8.8.8",
                    "CF-IPCountry": "US",
                    "X-Forwarded-For": "1.1.1.1, 9.9.9.9",
                },
            )
        home = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn("8.8.8.8", response.text)
        self.assertIn("Public", response.text)
        self.assertIn("Amerika Serikat (US)", response.text)
        self.assertIn("Google LLC", response.text)
        self.assertIn("Mountain View", response.text)
        self.assertIn("California", response.text)
        self.assertIn("AS15169", response.text)
        self.assertIn("CF-Connecting-IP", response.text)
        self.assertIn("My Public IP", home.text)


if __name__ == "__main__":
    unittest.main()
