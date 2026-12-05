# KTP test_ip_service_edges.py | Tes batas rumus IP | tests/test_ip_service_edges.py
# File apa: Tes regresi untuk batas IPv4/IPv6 di Subnet dan CIDR Range.
# Fungsi: Pastikan prefix, jumlah host, range, dan binary tidak rusak lagi.
# Route: Tidak punya route; jalankan python -m unittest discover -s tests.
# Konsep: Tes service langsung tanpa akses internet.
# Kalau error: Tes gagal menunjukkan hasil hitungan yang berubah.
# Kapan edit: Tambah kasus regresi untuk bug di dua service IP ini.
# File berhubungan: tools/IP/cidr_range/service.py, tools/IP/subnet/service.py.
import unittest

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


class SubnetEdgeTests(unittest.TestCase):
    def test_maximum_ipv4_host_route_does_not_overflow(self):
        result = hitung_subnet("255.255.255.255/32")

        self.assertEqual(result["jumlah_host"], 0)
        self.assertEqual(result["range"], "-")

    def test_ipv4_point_to_point_range_remains_reversed(self):
        result = hitung_subnet("192.0.2.0/31")

        self.assertEqual(result["jumlah_host"], 0)
        self.assertEqual(result["range"], "192.0.2.1 - 192.0.2.0")

    def test_ipv6_network_binary_is_rendered_as_hextets(self):
        result = hitung_subnet("2001:db8::/64")

        groups = result["binary"].split(":")
        self.assertEqual(len(groups), 8)
        self.assertTrue(all(len(group) == 16 for group in groups))


if __name__ == "__main__":
    unittest.main()
