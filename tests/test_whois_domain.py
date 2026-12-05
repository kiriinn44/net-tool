# KTP test_whois_domain.py | Tes RDAP domain | tests/test_whois_domain.py
# File apa: Tes lookup dan tampilan data WHOIS domain.
# Fungsi: Memastikan RDAP domain jadi sumber registrasi dan error tidak jatuh ke hasil IP.
# Route: Tes route POST /ip/whois; jalankan python -m unittest discover -s tests.
# Konsep: Semua panggilan RDAP/DoH dimock, tidak mengakses internet.
# Kalau error: Tes gagal menunjukkan data domain atau pesan error yang keliru.
# Kapan edit: Tambah kasus regresi untuk lookup RDAP domain.
# File berhubungan: tools/IP/whois/service_whois.py, router.py, whois.html.
import html
import json
from io import BytesIO
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from main import app
from tools.IP.whois import router as whois_router
from tools.IP.whois import service_whois


def contoh_data_domain():
    return {
        "ldhName": "EXAMPLE.COM",
        "events": [
            {"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2025-01-01T00:00:00Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]],
            },
            {
                "roles": ["abuse"],
                "vcardArray": ["vcard", [["email", {}, "text", "abuse@example.com"]]],
            },
        ],
        "nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}],
        "status": ["active"],
    }


class WhoisDomainTests(unittest.TestCase):
    def test_domain_rdap_uses_iana_bootstrap_and_domain_endpoint(self):
        bootstrap = {"services": [[["com"], ["https://rdap.example/"]]]}
        responses = [
            BytesIO(json.dumps(bootstrap).encode()),
            BytesIO(json.dumps(contoh_data_domain()).encode()),
        ]

        with patch("urllib.request.urlopen", side_effect=responses) as urlopen:
            data = service_whois.cari_rdap_domain("Example.com")

        request = urlopen.call_args_list[1].args[0]
        self.assertEqual(request.full_url, "https://rdap.example/domain/example.com")
        self.assertEqual(data["ldhName"], "EXAMPLE.COM")

    def test_domain_result_keeps_registration_and_ip_data_separate(self):
        ip_data = {
            "startAddress": "203.0.113.0",
            "endAddress": "203.0.113.255",
            "name": "EXAMPLE-NET",
            "entities": [],
        }
        with patch.object(service_whois, "cari_rdap_domain", return_value=contoh_data_domain()), \
                patch.object(service_whois, "cari_ip_asli_pakai_doh", return_value=("203.0.113.4", "example.com")), \
                patch.object(service_whois, "cari_rdap_ip", return_value=ip_data), \
                patch.object(service_whois, "cari_info_asn_ip", return_value={
                    "asn": "AS64500",
                    "prefix": "203.0.113.0/24",
                    "rdap": {"name": "Example Organization", "entities": []},
                }):
            result = service_whois.cek_input("example.com")

        self.assertEqual(result["tipe"], "Domain")
        self.assertEqual(result["registrar"], "Example Registrar")
        self.assertEqual(result["expired"], "2030-01-01T00:00:00Z")
        self.assertEqual(result["nameserver"], "NS1.EXAMPLE.COM")
        self.assertEqual(result["ip"], "203.0.113.4")
        self.assertEqual(result["ip_info"]["asn"], "AS64500")
        self.assertEqual(result["ip_info"]["organisasi"], "Example Organization")
        self.assertEqual(result["ip_info"]["nama_network"], "EXAMPLE-NET")

    def test_ip_lookup_parses_asn_organization_location_and_ipv6_range(self):
        ip_data = {
            "startAddress": "2001:db8::",
            "endAddress": "2001:db8::ffff",
            "name": "EXAMPLE-V6",
            "country": "US",
            "entities": [
                {
                    "roles": ["registrant"],
                    "vcardArray": [
                        "vcard",
                        [
                            ["fn", {}, "text", "Example Network"],
                            ["org", {}, "text", ["Example Org"]],
                            ["adr", {}, "text", ["", "", "Main St", "Example City", "CA", "90000", "us"]],
                        ],
                    ],
                },
            ],
        }
        asn_data = {
            "asn": "AS64500",
            "prefix": "2001:db8::/112",
            "rdap": {"name": "Example ASN Organization", "entities": []},
        }

        result = service_whois.olah_hasil_rdap(ip_data, "2001:db8::1", data_asn=asn_data)

        self.assertEqual(result["asn"], "AS64500")
        self.assertEqual(result["organisasi"], "Example ASN Organization")
        self.assertEqual(result["lokasi"], "Main St, Example City, CA, 90000")
        self.assertEqual(result["negara"], "US")
        self.assertEqual(result["cidr"], "2001:db8::/112")
        self.assertEqual(result["jumlah_ip"], 65536)

    def test_ip_lookup_uses_mocked_network_info_and_asn_rdap(self):
        responses = [
            {"data": {"asns": [64500], "prefix": "192.0.2.0/24"}},
            {"services": [[["64500-64510"], ["https://rdap.example/"]]]},
            {"handle": "AS64500", "name": "Example ASN"},
        ]
        with patch.object(service_whois, "ambil_json_rdap", side_effect=responses) as lookup:
            result = service_whois.cari_info_asn_ip("192.0.2.1")

        self.assertEqual(result["asn"], "AS64500")
        self.assertEqual(result["prefix"], "192.0.2.0/24")
        self.assertEqual(result["rdap"]["name"], "Example ASN")
        self.assertEqual(lookup.call_args_list[2].args[0], "https://rdap.example/autnum/64500")

    def test_ip_lookup_keeps_rdap_data_when_asn_lookup_fails(self):
        ip_data = {
            "startAddress": "192.0.2.0",
            "endAddress": "192.0.2.255",
            "name": "TEST-NET",
            "entities": [],
        }
        with patch.object(service_whois, "cari_rdap_ip", return_value=ip_data), \
                patch.object(service_whois, "cari_info_asn_ip", side_effect=ValueError("ASN unavailable")):
            result = service_whois.cek_input("192.0.2.1")

        self.assertEqual(result["tipe"], "IP")
        self.assertEqual(result["cidr"], "192.0.2.0/24")
        self.assertEqual(result["asn"], "-")
        self.assertIn("ASN unavailable", result["asn_error"])

    def test_ip_route_displays_related_network_details(self):
        result = {
            "tipe": "IP",
            "ip": "192.0.2.1",
            "asn": "AS64500",
            "organisasi": "Example Org",
            "lokasi": "Example City",
            "cidr": "192.0.2.0/24",
            "net_range": "192.0.2.0 - 192.0.2.255",
            "nama_network": "EXAMPLE-NET",
            "owner": "Example Org",
            "negara": "US",
            "jumlah_ip": 256,
            "status": "active",
            "abuse": "-",
            "rule_openclash": "IP-CIDR,192.0.2.0/24,PROXY,no-resolve",
        }
        with patch.object(whois_router, "cek_input", return_value=result):
            response = TestClient(app).post("/ip/whois", data={"target": "192.0.2.1"})

        self.assertEqual(response.status_code, 200)
        self.assertIn("Informasi IP Terkait", response.text)
        self.assertIn("AS64500", response.text)
        self.assertIn("Example Org", response.text)
        self.assertIn("Example City", response.text)

    def test_domain_rdap_failure_does_not_fall_back_to_ip(self):
        with patch.object(
            service_whois,
            "cari_rdap_domain",
            side_effect=ValueError("RDAP domain 'example.com' gagal mengambil data registrasi: HTTP 404"),
        ), patch.object(service_whois, "cari_ip_asli_pakai_doh") as doh_lookup:
            with self.assertRaisesRegex(ValueError, "RDAP domain.*gagal mengambil data registrasi"):
                service_whois.cek_input("example.com")

        doh_lookup.assert_not_called()

    def test_route_displays_domain_rdap_error_without_ip_result(self):
        message = "RDAP domain 'example.com' gagal mengambil data registrasi: HTTP 404"
        with patch.object(whois_router, "cek_input", side_effect=ValueError(message)):
            response = TestClient(app).post("/ip/whois", data={"target": "example.com"})

        self.assertEqual(response.status_code, 200)
        self.assertIn(message, html.unescape(response.text))
        self.assertNotIn("Informasi IP Terkait", response.text)
        self.assertNotIn("Hasil: example.com", response.text)


if __name__ == "__main__":
    unittest.main()
