# KTP test_cek_cidr.py | Tes cek IP / CIDR | tests/test_cek_cidr.py
# File apa: Tes membership, overlap, validasi, dan route tool cek CIDR.
# Fungsi: Memastikan hasil IPv4/IPv6 serta error CIDR ditampilkan dengan benar.
# Route: Tes GET/POST /ip/cek-cidr; jalankan python -m unittest discover -s tests.
# Konsep: Perhitungan lokal memakai ipaddress, tanpa akses internet.
# Kalau error: Tes gagal menunjukkan status atau route yang salah.
# Kapan edit: Tambah regresi untuk perubahan tool cek IP/CIDR.
# File berhubungan: tools/IP/cek_cidr/, main.py.
import unittest

from fastapi.testclient import TestClient

from main import app
from tools.IP.cek_cidr.service import cek_ip_dan_overlap


class CekCidrTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_ipv4_membership_and_overlapping_cidrs(self):
        result = cek_ip_dan_overlap(
            "192.168.1.200",
            "192.168.1.0/24\n192.168.1.128/25\n192.168.2.0/24",
        )

        self.assertEqual(
            [item["status"] for item in result["keanggotaan"]],
            ["Termasuk", "Termasuk", "Tidak Termasuk"],
        )
        self.assertEqual(
            [item["status"] for item in result["overlap"]],
            ["Overlap", "Tidak Overlap", "Tidak Overlap"],
        )

    def test_ipv6_membership_and_overlap(self):
        result = cek_ip_dan_overlap(
            "2001:db8:1::10",
            "2001:db8::/32\n2001:db8:1::/48\n2001:db9::/32",
        )

        self.assertEqual(
            [item["status"] for item in result["keanggotaan"]],
            ["Termasuk", "Termasuk", "Tidak Termasuk"],
        )
        self.assertEqual(
            [item["status"] for item in result["overlap"]],
            ["Overlap", "Tidak Overlap", "Tidak Overlap"],
        )

    def test_mixed_ip_versions_never_match_or_overlap(self):
        result = cek_ip_dan_overlap("192.0.2.1", "2001:db8::/32\n192.0.2.0/24")

        self.assertEqual(result["keanggotaan"][0]["status"], "Tidak Termasuk")
        self.assertEqual(result["overlap"][0]["status"], "Tidak Overlap")

    def test_invalid_cidr_reports_its_line(self):
        with self.assertRaisesRegex(ValueError, "CIDR pada baris 2 tidak valid"):
            cek_ip_dan_overlap("192.0.2.1", "192.0.2.0/24\ninvalid")

    def test_row_limit_bounds_overlap_pairs(self):
        daftar_50 = "\n".join(f"10.{i}.0.0/16" for i in range(50))
        result = cek_ip_dan_overlap("10.0.0.1", daftar_50)
        self.assertEqual(len(result["keanggotaan"]), 50)
        self.assertEqual(len(result["overlap"]), 50 * 49 // 2)

        daftar_51 = daftar_50 + "\n10.50.0.0/16"
        with self.assertRaisesRegex(ValueError, "maksimal 50 baris"):
            cek_ip_dan_overlap("10.0.0.1", daftar_51)

    def test_classification_is_reported_for_ip_and_cidrs(self):
        result = cek_ip_dan_overlap(
            "198.18.0.23", "198.18.0.0/15\n100.64.0.0/10"
        )
        self.assertTrue(result["jenis"].startswith("Fake-IP"))
        self.assertTrue(result["keanggotaan"][0]["jenis"].startswith("Fake-IP"))
        self.assertTrue(result["keanggotaan"][1]["jenis"].startswith("CGNAT"))

    def test_route_is_listed_on_home_and_renders_results(self):
        response = self.client.post(
            "/ip/cek-cidr",
            data={
                "ip": "192.168.1.10",
                "daftar_cidr": "192.168.1.0/24\n192.168.1.128/25",
            },
        )
        home = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn("Termasuk", response.text)
        self.assertIn("Overlap", response.text)
        self.assertIn("Cek IP / CIDR Overlap", home.text)


if __name__ == "__main__":
    unittest.main()
