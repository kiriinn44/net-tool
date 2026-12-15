# KTP test_ip_service_edges.py | Tes batas rumus IP | tests/test_ip_service_edges.py
# File apa: Tes regresi untuk batas IPv4/IPv6 di Subnet dan CIDR Range.
# Fungsi: Pastikan prefix, jumlah host, range, dan binary tidak rusak lagi.
# Route: Tidak punya route; jalankan python -m unittest discover -s tests.
# Konsep: Tes service langsung tanpa akses internet.
# Kalau error: Tes gagal menunjukkan hasil hitungan yang berubah.
# Kapan edit: Tambah kasus regresi untuk bug di dua service IP ini.
# File berhubungan: tools/IP/cidr_range/service.py, tools/IP/subnet/service.py.
import unittest

from fastapi.testclient import TestClient

from main import app
from tools.IP.cidr_range.service import range_ke_cidr
from tools.IP.subnet.service import hitung_subnet


class CidrRangeEdgeTests(unittest.TestCase):
    def test_ipv6_range_finds_smallest_supernet(self):
        result = range_ke_cidr("2001:db8::1", "2001:db8::2")

        self.assertEqual(result["cidr_utama"], "2001:db8::/126")
        self.assertEqual(result["jumlah_ip"], 2)
        self.assertEqual(result["jumlah_host"], 2)

    def test_ipv6_single_network_counts_all_addresses_as_hosts(self):
        result = range_ke_cidr("2001:db8::", "2001:db8::3")

        self.assertEqual(result["cidr_utama"], "2001:db8::/126")
        self.assertEqual(result["jumlah_host"], 4)


    def test_exact_cidr_list_for_non_aligned_range(self):
        result = range_ke_cidr("192.168.1.1", "192.168.1.10")

        self.assertEqual(
            result["cidr_persis"],
            [
                "192.168.1.1/32",
                "192.168.1.2/31",
                "192.168.1.4/30",
                "192.168.1.8/31",
                "192.168.1.10/32",
            ],
        )
        self.assertFalse(result["persis_satu_network"])
        self.assertEqual(result["supernet"], "192.168.1.0/28")
        self.assertIn("lebih lebar", result["penjelasan"])

    def test_31_and_32_single_network_host_counts(self):
        self.assertEqual(range_ke_cidr("192.168.1.0", "192.168.1.1")["jumlah_host"], 2)
        self.assertEqual(range_ke_cidr("192.168.1.1", "192.168.1.1")["jumlah_host"], 1)
        self.assertEqual(
            range_ke_cidr("2001:db8::", "2001:db8::1")["cidr_persis"],
            ["2001:db8::/127"],
        )

    def test_mixed_versions_rejected_clearly(self):
        with self.assertRaisesRegex(ValueError, "sama-sama IPv4 atau IPv6"):
            range_ke_cidr("192.168.1.1", "2001:db8::1")

    def test_route_displays_exact_cidr_list_and_supernet_label(self):
        response = TestClient(app).post(
            "/ip/cidr-range",
            data={"ip_awal": "192.168.1.1", "ip_akhir": "192.168.1.10"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("Daftar CIDR Persis (5 network)", response.text)
        for cidr in ("192.168.1.1/32", "192.168.1.4/30", "192.168.1.10/32"):
            self.assertIn(cidr, response.text)
        self.assertIn("Supernet Terkecil (lebih lebar dari range)", response.text)


class SubnetEdgeTests(unittest.TestCase):
    def test_maximum_ipv4_host_route_does_not_overflow(self):
        result = hitung_subnet("255.255.255.255/32")

        self.assertEqual(result["jumlah_host"], 1)
        self.assertEqual(result["range"], "255.255.255.255 - 255.255.255.255")

    def test_ipv4_31_point_to_point_both_addresses_usable(self):
        result = hitung_subnet("192.0.2.0/31")

        self.assertEqual(result["jumlah_host"], 2)
        self.assertEqual(result["range"], "192.0.2.0 - 192.0.2.1")
        self.assertIn("Tidak ada", result["broadcast"])

    def test_ipv4_32_host_route_one_usable(self):
        result = hitung_subnet("192.0.2.1/32")

        self.assertEqual(result["jumlah_host"], 1)
        self.assertEqual(result["range"], "192.0.2.1 - 192.0.2.1")

    def test_ipv6_127_and_128_have_no_broadcast(self):
        p2p = hitung_subnet("2001:db8::/127")
        host = hitung_subnet("2001:db8::1/128")

        self.assertEqual(p2p["jumlah_host"], 2)
        self.assertEqual(p2p["range"], "2001:db8:: - 2001:db8::1")
        self.assertIn("Tidak ada", p2p["broadcast"])
        self.assertEqual(host["jumlah_host"], 1)
        self.assertEqual(host["range"], "2001:db8::1 - 2001:db8::1")
        self.assertIn("Tidak ada", host["broadcast"])

    def test_ipv6_subnet_counts_all_addresses_no_forced_broadcast(self):
        result = hitung_subnet("2001:db8::/64")

        self.assertEqual(result["jumlah_host"], 2**64)
        self.assertEqual(result["jumlah_alamat"], 2**64)
        self.assertIn("Tidak ada", result["broadcast"])
        self.assertTrue(result["range"].startswith("2001:db8:: - "))

    def test_ipv6_network_binary_is_rendered_as_hextets(self):
        result = hitung_subnet("2001:db8::/64")

        groups = result["binary"].split(":")
        self.assertEqual(len(groups), 8)
        self.assertTrue(all(len(group) == 16 for group in groups))


if __name__ == "__main__":
    unittest.main()
