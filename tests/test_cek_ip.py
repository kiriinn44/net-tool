# KTP test_cek_ip.py | Tes tool Cek IP | tests/test_cek_ip.py
# File apa: Tes klasifikasi IP dan route tool Cek IP.
# Fungsi: Memastikan private/public, kelas, detail ISP/lokasi/ASN, validasi, dan halaman berjalan.
# Route: Tes GET/POST /ip/cek-ip serta halaman Home dan tool yang ada.
# Konsep: TestClient lokal; tidak menghubungi internet.
# Kalau error: Tes menunjukkan route atau klasifikasi yang gagal.
# Kapan edit: Tambah regresi untuk perubahan tool Cek IP.
# File berhubungan: tools/IP/cek_ip/, main.py.
import unittest

from fastapi.testclient import TestClient

from main import app
from tools.IP.cek_ip.service import cek_ip


class CekIpTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_classifies_ipv4_private_and_public(self):
        private = cek_ip(
            "192.168.1.10",
            detail_lookup=lambda ip: self.fail("IP private tidak boleh lookup"),
        )
        public = cek_ip(
            "8.8.8.8",
            detail_lookup=lambda ip: {
                "isp": "Google LLC",
                "layanan": "Data Center/Transit atau Proxy/VPN",
                "kota": "Mountain View",
                "region": "California",
                "negara_provider": "Amerika Serikat (US) 🇺🇸",
                "asn": "AS15169 — Google LLC",
            },
        )

        self.assertEqual(private["jenis"], "Private")
        self.assertEqual(private["kelas"], "C")
        self.assertEqual(private["negara"], "Tidak berlaku (IP non-global)")
        self.assertEqual(public["jenis"], "Public")
        self.assertEqual(public["kelas"], "A")
        self.assertEqual(public["isp"], "Google LLC")
        self.assertEqual(public["kota"], "Mountain View")
        self.assertEqual(public["negara"], "Amerika Serikat (US) 🇺🇸")
        self.assertEqual(public["asn"], "AS15169 — Google LLC")

    def test_ipv6_has_no_class(self):
        result = cek_ip(
            "2001:4860:4860::8888",
            detail_lookup=lambda ip: {
                "isp": "Google LLC",
                "layanan": "Tidak diketahui",
                "kota": "Tidak diketahui",
                "region": "Tidak diketahui",
                "negara_provider": "Tidak diketahui",
                "asn": "AS15169 — Google LLC",
            },
        )

        self.assertEqual(result["versi"], "IPv6")
        self.assertEqual(result["jenis"], "Public")
        self.assertEqual(result["kelas"], "Tidak berlaku (IPv6)")

    def test_invalid_ip_is_reported(self):
        with self.assertRaisesRegex(ValueError, "IP tidak valid"):
            cek_ip("not-an-ip")

    def test_home_and_all_tool_pages_return_200(self):
        paths = [
            "/",
            "/subnet",
            "/konverter-ip",
            "/ip/cidr-range",
            "/ip/whois",
            "/ip/cek-ip",
        ]

        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

        home = self.client.get("/")
        self.assertIn("Cek IP", home.text)

    def test_post_displays_result_and_invalid_input_error(self):
        valid = self.client.post("/ip/cek-ip", data={"ip": "192.168.1.10"})
        invalid = self.client.post("/ip/cek-ip", data={"ip": "not-an-ip"})

        self.assertEqual(valid.status_code, 200)
        self.assertIn("Private", valid.text)
        self.assertIn("Kelas IP", valid.text)
        self.assertIn("Tidak berlaku (IP non-global)", valid.text)
        self.assertEqual(invalid.status_code, 200)
        self.assertIn("IP tidak valid", invalid.text)


if __name__ == "__main__":
    unittest.main()
