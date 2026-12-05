# KTP test_ip_converter.py | Tes konversi IPv4/IPv6 | tests/test_ip_converter.py
# File apa: Tes regresi output binary dan hexadecimal Konverter IP.
# Fungsi: Memastikan konversi IPv6 penuh dan format IPv4 tidak berubah.
# Route: Tidak punya route; jalankan python -m unittest discover -s tests.
# Konsep: Tes service langsung, tanpa akses internet.
# Kalau error: Tes gagal menunjukkan format konversi yang salah.
# Kapan edit: Tambah kasus regresi untuk format konversi IP.
# File berhubungan: tools/IP/konverter_ip/service.py.
import unittest

from tools.IP.konverter_ip.service import konversi


class IpConverterTests(unittest.TestCase):
    def test_ipv6_returns_full_128_bit_binary_and_32_digit_hex(self):
        result = konversi("2001:db8::1")

        self.assertEqual(len(result["binary"]), 128)
        self.assertEqual(
            result["binary"],
            "0010000000000001000011011011100000000000000000000000000000000000"
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        self.assertEqual(result["hex"], "20010db8000000000000000000000001")

    def test_ipv4_output_format_remains_unchanged(self):
        result = konversi("192.168.1.1")

        self.assertEqual(result["binary"], "11000000.10101000.00000001.00000001")
        self.assertEqual(result["hex"], "c0.a8.01.01")


if __name__ == "__main__":
    unittest.main()
