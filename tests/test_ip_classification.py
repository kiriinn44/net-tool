# KTP test_ip_classification.py | Tes klasifikasi IP bersama
# File apa: Tes label kategori yang konsisten antar-tool IP.
# Fungsi: CGNAT/multicast/loopback/link-local/dokumentasi/fake-IP tidak
#         boleh tertukar dengan Private/Public di tool mana pun.
# Route: Tes service + POST /ip/cek-ip; tanpa akses internet.
# Konsep: Satu modul tools/IP/classification.py dipakai semua tool IP.
# Kalau error: Ada tool yang kembali memakai is_private/is_global mentah.
# Kapan edit: Tambah kategori/range klasifikasi baru.
# File berhubungan: tools/IP/classification.py dan service tool IP.
import ipaddress
import unittest

from fastapi.testclient import TestClient

from main import app
from tools.IP.cek_ip.service import cek_ip
from tools.IP.classification import klasifikasi_ip, klasifikasi_network
from tools.IP.konverter_ip.service import konversi
from tools.IP.my_ip.service import klasifikasi_ip as klasifikasi_my_ip
from tools.IP.subnet.service import hitung_subnet


KASUS = [
    ("100.64.1.1", "CGNAT"),
    ("100.127.255.1", "CGNAT"),
    ("224.0.0.1", "Multicast"),
    ("ff02::1", "Multicast"),
    ("127.0.0.1", "Loopback"),
    ("::1", "Loopback"),
    ("169.254.1.1", "Link-local"),
    ("fe80::1", "Link-local"),
    ("192.0.2.1", "Dokumentasi"),
    ("198.51.100.1", "Dokumentasi"),
    ("203.0.113.1", "Dokumentasi"),
    ("2001:db8::1", "Dokumentasi"),
    ("198.18.0.23", "Fake-IP"),
    ("198.19.1.43", "Fake-IP"),
    ("192.168.1.1", "Private"),
    ("10.0.0.1", "Private"),
    ("172.16.0.1", "Private"),
    ("fd00::1", "Private"),
    ("8.8.8.8", "Public"),
    ("2001:4860:4860::8888", "Public"),
]


class IpClassificationTests(unittest.TestCase):
    def test_categories_consistent_across_tools(self):
        for teks, awalan in KASUS:
            with self.subTest(ip=teks):
                self.assertTrue(klasifikasi_ip(teks).startswith(awalan))
                self.assertTrue(konversi(teks)["jenis"].startswith(awalan))
                self.assertTrue(
                    klasifikasi_my_ip(ipaddress.ip_address(teks))["jenis"]
                    .startswith(awalan)
                )
                hasil = cek_ip(
                    teks,
                    detail_lookup=lambda ip: {
                        "isp": "x",
                        "layanan": "x",
                        "kota": "x",
                        "region": "x",
                        "negara_provider": "x",
                        "asn": "x",
                    },
                )
                self.assertTrue(hasil["jenis"].startswith(awalan))

    def test_non_public_categories_never_lookup_provider(self):
        for teks, awalan in KASUS:
            if awalan == "Public":
                continue
            with self.subTest(ip=teks):
                hasil = cek_ip(
                    teks,
                    detail_lookup=lambda ip: self.fail(
                        "IP non-public tidak boleh lookup provider"
                    ),
                )
                self.assertEqual(hasil["global"], "Tidak")
                self.assertEqual(
                    hasil["isp"], "Tidak berlaku (IP non-global)"
                )

    def test_special_flags_on_cek_ip(self):
        self.assertEqual(cek_ip("100.64.1.1")["cgnat"], "Ya")
        self.assertEqual(cek_ip("192.0.2.1")["dokumentasi"], "Ya")
        self.assertEqual(cek_ip("198.18.0.23")["fake_ip"], "Ya")
        self.assertEqual(cek_ip("224.0.0.1")["multicast"], "Ya")

    def test_network_classification_in_subnet_tool(self):
        kasus = [
            ("100.64.0.0/10", "CGNAT"),
            ("224.0.0.0/4", "Multicast"),
            ("127.0.0.0/8", "Loopback"),
            ("169.254.0.0/16", "Link-local"),
            ("192.0.2.0/24", "Dokumentasi"),
            ("198.18.0.0/15", "Fake-IP"),
            ("192.168.0.0/16", "Private"),
            ("8.8.8.0/24", "Public"),
        ]
        for cidr, awalan in kasus:
            with self.subTest(cidr=cidr):
                self.assertTrue(klasifikasi_network(cidr).startswith(awalan))
                self.assertTrue(hitung_subnet(cidr)["jenis"].startswith(awalan))

    def test_network_crossing_categories_is_mixed(self):
        self.assertTrue(
            klasifikasi_network("192.168.0.0/15").startswith("Campuran")
        )

    def test_route_shows_fake_ip_classification(self):
        response = TestClient(app).post(
            "/ip/cek-ip", data={"ip": "198.18.0.23"}
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("Fake-IP / Benchmarking", response.text)


if __name__ == "__main__":
    unittest.main()
