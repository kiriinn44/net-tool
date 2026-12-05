# KTP test_my_ip.py | Tes tool My Public IP | tests/test_my_ip.py
# File apa: Tes pemilihan sumber IP dan halaman My Public IP.
# Fungsi: Memastikan header, remote address, fallback, dan klasifikasi bekerja.
# Route: Tes GET /ip/my-ip; jalankan python -m unittest discover -s tests.
# Konsep: TestClient lokal, tanpa akses internet.
# Kalau error: Tes gagal menunjukkan sumber atau klasifikasi IP yang keliru.
# Kapan edit: Tambah regresi untuk perubahan tool My Public IP.
# File berhubungan: tools/IP/my_ip/, main.py.
import unittest

from fastapi.testclient import TestClient

from main import app
from tools.IP.my_ip.service import deteksi_ip_pengguna, info_ip_pengguna


class MyPublicIpTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_uses_forwarded_ip_when_remote_is_private(self):
        ip, source = deteksi_ip_pengguna("8.8.8.8, 10.0.0.1", "127.0.0.1")

        self.assertEqual(str(ip), "8.8.8.8")
        self.assertEqual(source, "X-Forwarded-For")

    def test_uses_public_remote_address_over_untrusted_forwarded_header(self):
        ip, source = deteksi_ip_pengguna("1.1.1.1", "8.8.8.8")

        self.assertEqual(str(ip), "8.8.8.8")
        self.assertEqual(source, "Remote address")

    def test_falls_back_to_remote_address_if_forwarded_header_is_invalid(self):
        result = info_ip_pengguna("not-an-ip", "192.168.1.20")

        self.assertEqual(result["ip"], "192.168.1.20")
        self.assertEqual(result["versi"], "IPv4")
        self.assertEqual(result["jenis"], "Private")

    def test_returns_no_result_if_both_sources_are_invalid(self):
        self.assertIsNone(info_ip_pengguna("invalid", "unknown"))

    def test_route_is_listed_on_home_and_renders_detected_ip(self):
        response = self.client.get("/ip/my-ip", headers={"X-Forwarded-For": "8.8.8.8"})
        home = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn("8.8.8.8", response.text)
        self.assertIn("Public", response.text)
        self.assertIn("My Public IP", home.text)


if __name__ == "__main__":
    unittest.main()
