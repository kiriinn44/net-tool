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
import unittest
from unittest.mock import MagicMock, patch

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
        responses = []
        for payload in (bootstrap, contoh_data_domain()):
            response = MagicMock()
            response.iter_bytes.return_value = [json.dumps(payload).encode()]
            responses.append(response)

        client = MagicMock()
        client.__enter__.return_value.stream.return_value.__enter__.side_effect = responses
        with patch.object(
            service_whois.httpx,
            "Client",
            return_value=client,
        ) as mock_client:
            data = service_whois.cari_rdap_domain("Example.com")

        self.assertEqual(data["ldhName"], "EXAMPLE.COM")
        mock_client.assert_called_with(timeout=8, trust_env=False, proxy=None)
        second_request = client.__enter__.return_value.stream.call_args_list[1]
        self.assertEqual(
            second_request.args[1],
            "https://rdap.example/domain/example.com",
        )

    def test_real_ip_lookup_uses_direct_bootstrap_doh_and_skips_fake_ip(self):
        results = [
            {
                "resolver": "Google DNS-over-HTTPS",
                "status": "NOERROR",
                "success": True,
                "records": [{"type": "A", "data": "198.18.0.10"}],
            },
            {
                "resolver": "Cloudflare DNS-over-HTTPS",
                "status": "NOERROR",
                "success": True,
                "records": [{"type": "A", "data": "203.0.113.4"}],
            },
        ]
        with patch.object(
            service_whois,
            "_lookup_resolver",
            side_effect=results,
        ) as lookup:
            ip, domain = service_whois.cari_ip_asli_pakai_doh("Example.com")

        self.assertEqual((ip, domain), ("203.0.113.4", "example.com"))
        self.assertEqual(lookup.call_count, 2)
        self.assertEqual(lookup.call_args_list[0].args[0]["hostname"], "dns.google")
        self.assertEqual(
            lookup.call_args_list[1].args[0]["hostname"],
            "cloudflare-dns.com",
        )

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
        self.assertEqual(
            result["rule_openclash"],
            "DOMAIN-SUFFIX,example.com,PROXY",
        )
        self.assertEqual(
            result["ip_info"]["rule_openclash_cidr"],
            ["IP-CIDR,203.0.113.0/24,PROXY,no-resolve"],
        )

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
        self.assertEqual(
            result["rule_openclash_cidr"],
            ["IP-CIDR6,2001:db8::/112,PROXY,no-resolve"],
        )
        self.assertEqual(result["prefix_tunggal"], 128)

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

    def test_non_cidr_range_is_split_into_valid_openclash_rules(self):
        result = service_whois.olah_hasil_rdap(
            {
                "startAddress": "57.155.0.1",
                "endAddress": "57.155.0.6",
                "name": "EXAMPLE-NET",
                "entities": [],
            },
            "57.155.0.3",
        )

        self.assertEqual(result["cidr"], "57.155.0.1 - 57.155.0.6")
        self.assertEqual(
            result["rule_openclash_cidr"],
            [
                "IP-CIDR,57.155.0.1/32,PROXY,no-resolve",
                "IP-CIDR,57.155.0.2/31,PROXY,no-resolve",
                "IP-CIDR,57.155.0.4/31,PROXY,no-resolve",
                "IP-CIDR,57.155.0.6/32,PROXY,no-resolve",
            ],
        )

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
            "rule_openclash_cidr": [
                "IP-CIDR,192.0.2.0/24,PROXY,no-resolve"
            ],
            "prefix_tunggal": 32,
        }
        with patch.object(whois_router, "cek_input", return_value=result):
            response = TestClient(app).post("/ip/whois", data={"target": "192.0.2.1"})

        self.assertEqual(response.status_code, 200)
        self.assertIn("Informasi IP Terkait", response.text)
        self.assertIn("AS64500", response.text)
        self.assertIn("Example Org", response.text)
        self.assertIn("Example City", response.text)

    def test_domain_route_displays_domain_and_cidr_openclash_rules(self):
        result = {
            "tipe": "Domain",
            "domain": "github.com",
            "registrar": "Example Registrar",
            "dibuat": "-",
            "expired": "-",
            "update_terakhir": "-",
            "nameserver": "NS1.EXAMPLE.COM",
            "status": "active",
            "abuse": "-",
            "rule_openclash": "DOMAIN-SUFFIX,github.com,PROXY",
            "ip": "57.155.223.240",
            "ip_info": {
                "asn": "-",
                "organisasi": "Example Org",
                "lokasi": "-",
                "cidr": "57.155.0.0/16",
                "net_range": "57.155.0.0 - 57.155.255.255",
                "nama_network": "cloud",
                "owner": "Example Org",
                "negara": "SG",
                "rule_openclash_cidr": [
                    "IP-CIDR,57.155.0.0/16,PROXY,no-resolve"
                ],
            },
        }
        with patch.object(whois_router, "cek_input", return_value=result):
            response = TestClient(app).post(
                "/ip/whois", data={"target": "github.com"}
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn("DOMAIN-SUFFIX,github.com,PROXY", response.text)
        self.assertIn(
            "IP-CIDR,57.155.0.0/16,PROXY,no-resolve", response.text
        )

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
