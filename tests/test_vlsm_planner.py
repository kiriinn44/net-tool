# KTP test_vlsm_planner.py | Tes alokasi VLSM | tests/test_vlsm_planner.py
# File apa: Tes perhitungan, kapasitas, validasi, dan route VLSM Planner.
# Fungsi: Memastikan subnet terbesar dialokasikan dulu dan hasilnya muat di CIDR dasar.
# Route: Tes GET/POST /ip/vlsm-planner; jalankan python -m unittest discover -s tests.
# Konsep: Perhitungan lokal memakai ipaddress, tanpa akses internet.
# Kalau error: Tes gagal menunjukkan hasil alokasi atau pesan kapasitas yang keliru.
# Kapan edit: Tambah regresi untuk perubahan tool VLSM Planner.
# File berhubungan: tools/IP/vlsm_planner/, main.py.
import unittest

from fastapi.testclient import TestClient

from main import app
from tools.IP.vlsm_planner.service import rencanakan_vlsm


class VlsmPlannerTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_allocates_largest_subnet_first_and_reports_details(self):
        result = rencanakan_vlsm(
            "192.168.10.0/24",
            "Small, 10\nLarge, 100\nMedium, 50",
        )

        allocations = result["alokasi"]
        self.assertEqual([item["nama"] for item in allocations], ["Large", "Medium", "Small"])
        self.assertEqual([item["network"] for item in allocations], [
            "192.168.10.0",
            "192.168.10.128",
            "192.168.10.192",
        ])
        self.assertEqual(allocations[0]["broadcast"], "192.168.10.127")
        self.assertEqual(allocations[0]["range_host"], "192.168.10.1 - 192.168.10.126")
        self.assertEqual(allocations[0]["subnet_mask"], "255.255.255.128")
        self.assertEqual(allocations[0]["jumlah_host_usable"], 126)

    def test_ipv4_reports_remaining_space_and_utilization(self):
        result = rencanakan_vlsm(
            "192.168.10.0/24",
            "Small, 10\nLarge, 100\nMedium, 50",
        )

        self.assertEqual(result["total_alamat_dasar"], 256)
        self.assertEqual(result["total_alamat_dialokasikan"], 208)
        self.assertEqual(result["sisa_alamat"], 48)
        self.assertEqual(
            result["sisa_networks"],
            ["192.168.10.208/28", "192.168.10.224/27"],
        )
        self.assertEqual(result["utilisasi_persen"], 81.25)
        self.assertEqual(result["alokasi"][0]["utilisasi_host_persen"], 79.37)

    def test_ipv4_full_allocation_has_no_remaining_space(self):
        result = rencanakan_vlsm("192.168.1.0/30", "A, 2")

        self.assertEqual(result["sisa_alamat"], 0)
        self.assertEqual(result["sisa_networks"], [])
        self.assertEqual(result["utilisasi_persen"], 100.0)

    def test_route_renders_ipv4_remaining_space_and_utilization(self):
        response = self.client.post(
            "/ip/vlsm-planner",
            data={
                "network": "192.168.10.0/24",
                "kebutuhan": "Office, 20\nLab, 10",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("Sisa ruang alamat", response.text)
        self.assertIn("utilisasi", response.text)
        self.assertIn("192.168.10.48/28", response.text)

    def test_reports_clear_error_when_network_capacity_is_exceeded(self):
        with self.assertRaisesRegex(ValueError, "memerlukan.*sedangkan"):
            rencanakan_vlsm("192.168.1.0/28", "Office, 10\nLab, 10")

    def test_allocates_ipv6_prefixes_largest_first_and_reports_remaining_space(self):
        result = rencanakan_vlsm(
            "2001:db8::/48",
            "LAN-1, /64\nInfrastructure, /60\nLAN-2, 64",
        )

        allocations = result["alokasi"]
        self.assertEqual([item["nama"] for item in allocations], [
            "Infrastructure",
            "LAN-1",
            "LAN-2",
        ])
        self.assertEqual([item["network"] for item in allocations], [
            "2001:db8::",
            "2001:db8:0:10::",
            "2001:db8:0:11::",
        ])
        self.assertEqual(allocations[0]["prefix"], 60)
        self.assertEqual(allocations[1]["jumlah_alamat"], "18.446.744.073.709.551.616")
        self.assertTrue(result["sisa_networks"])

    def test_reports_clear_error_when_ipv6_capacity_is_exceeded(self):
        with self.assertRaisesRegex(ValueError, "memerlukan.*sedangkan"):
            rencanakan_vlsm("2001:db8::/64", "Office, /64\nLab, /64")

    def test_rejects_ipv6_subnet_prefix_wider_than_base_network(self):
        with self.assertRaisesRegex(ValueError, "lebih luas daripada"):
            rencanakan_vlsm("2001:db8::/48", "Office, /47")

    def test_rejects_ipv6_prefix_outside_supported_range(self):
        with self.assertRaisesRegex(ValueError, "antara /0 dan /128"):
            rencanakan_vlsm("2001:db8::/48", "Office, /129")

    def test_route_renders_ipv6_allocations_and_remaining_space(self):
        response = self.client.post(
            "/ip/vlsm-planner",
            data={
                "network": "2001:db8::/48",
                "kebutuhan": "Office, /64\nLab, /64",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("Rentang alamat", response.text)
        self.assertIn("2001:db8::/64", response.text)
        self.assertIn("Sisa ruang alamat", response.text)

    def test_route_is_listed_on_home_and_renders_allocation(self):
        response = self.client.post(
            "/ip/vlsm-planner",
            data={
                "network": "192.168.10.0/24",
                "kebutuhan": "Office, 20\nLab, 10",
            },
        )
        home = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn("192.168.10.0/27", response.text)
        self.assertIn("Host usable", response.text)
        self.assertIn("VLSM / Subnet Planner", home.text)

    def test_route_displays_capacity_error_and_keeps_inputs(self):
        response = self.client.post(
            "/ip/vlsm-planner",
            data={
                "network": "192.168.1.0/28",
                "kebutuhan": "Office, 10\nLab, 10",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("Kebutuhan subnet memerlukan", response.text)
        self.assertIn('value="192.168.1.0/28"', response.text)


if __name__ == "__main__":
    unittest.main()
