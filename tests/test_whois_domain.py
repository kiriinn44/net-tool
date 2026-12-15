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
    def setUp(self):
        service_whois.bersihkan_cache_bootstrap()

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
                "records": [{"type": "A", "data": "8.8.4.4"}],
            },
        ]
        with patch.object(
            service_whois,
            "_lookup_resolver",
            side_effect=results,
        ) as lookup:
            ip, domain = service_whois.cari_ip_asli_pakai_doh("Example.com")

        self.assertEqual((ip, domain), ("8.8.4.4", "example.com"))
        self.assertEqual(lookup.call_count, 2)
        self.assertEqual(lookup.call_args_list[0].args[0]["hostname"], "dns.google")
        self.assertEqual(
            lookup.call_args_list[1].args[0]["hostname"],
            "cloudflare-dns.com",
        )

    def test_domain_result_keeps_registration_and_ip_data_separate(self):
        ip_data = {
            "startAddress": "8.8.4.0",
            "endAddress": "8.8.4.255",
            "name": "EXAMPLE-NET",
            "entities": [],
        }
        with patch.object(service_whois, "cari_rdap_domain", return_value=contoh_data_domain()), \
                patch.object(service_whois, "cari_ip_asli_pakai_doh", return_value=("8.8.4.4", "example.com")), \
                patch.object(service_whois, "cari_rdap_ip", return_value=ip_data), \
                patch.object(service_whois, "cari_info_asn_ip", return_value={
                    "asn": "AS64500",
                    "prefix": "8.8.4.0/24",
                    "rdap": {"name": "Example Organization", "entities": []},
                }):
            result = service_whois.cek_input("example.com")

        self.assertEqual(result["tipe"], "Domain")
        self.assertEqual(result["registrar"], "Example Registrar")
        self.assertEqual(result["expired"], "2030-01-01T00:00:00Z")
        self.assertEqual(result["nameserver"], "NS1.EXAMPLE.COM")
        self.assertEqual(result["ip"], "8.8.4.4")
        self.assertEqual(result["ip_info"]["asn"], "AS64500")
        self.assertEqual(result["ip_info"]["prefix_bgp"], "8.8.4.0/24")
        self.assertEqual(result["ip_info"]["organisasi"], "Example Organization")
        self.assertEqual(result["ip_info"]["nama_network"], "EXAMPLE-NET")
        self.assertEqual(
            result["rule_openclash"],
            "DOMAIN-SUFFIX,example.com,PROXY",
        )
        self.assertEqual(
            result["ip_info"]["rule_openclash_cidr"],
            ["IP-CIDR,8.8.4.0/24,PROXY,no-resolve"],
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
            {"data": {"asns": [64500], "prefix": "8.8.8.0/24"}},
            {"services": [[["64500-64510"], ["https://rdap.example/"]]]},
            {"handle": "AS64500", "name": "Example ASN"},
        ]
        with patch.object(service_whois, "ambil_json_rdap", side_effect=responses) as lookup:
            result = service_whois.cari_info_asn_ip("8.8.8.8")

        self.assertEqual(result["asn"], "AS64500")
        self.assertEqual(result["prefix"], "8.8.8.0/24")
        self.assertEqual(result["rdap"]["name"], "Example ASN")
        self.assertEqual(lookup.call_args_list[2].args[0], "https://rdap.example/autnum/64500")

    def test_ip_lookup_keeps_rdap_data_when_asn_lookup_fails(self):
        ip_data = {
            "startAddress": "8.8.8.0",
            "endAddress": "8.8.8.255",
            "name": "TEST-NET",
            "entities": [],
        }
        with patch.object(service_whois, "cari_rdap_ip", return_value=ip_data), \
                patch.object(service_whois, "cari_info_asn_ip", side_effect=ValueError("ASN unavailable")):
            result = service_whois.cek_input("8.8.8.8")

        self.assertEqual(result["tipe"], "IP")
        self.assertEqual(result["cidr"], "8.8.8.0/24")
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
            "ip": "8.8.8.8",
            "asn": "AS64500",
            "prefix_bgp": "8.8.8.0/24",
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
            response = TestClient(app).post("/ip/whois", data={"target": "8.8.8.8"})

        self.assertEqual(response.status_code, 200)
        self.assertIn("Informasi IP Terkait", response.text)
        self.assertIn("AS64500", response.text)
        self.assertIn("Prefix BGP (RIPEstat)", response.text)
        self.assertIn("8.8.8.0/24", response.text)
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
                "asn": "AS64500",
                "prefix_bgp": "57.155.0.0/16",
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
        self.assertIn("Prefix BGP (RIPEstat)", response.text)
        self.assertIn("57.155.0.0/16", response.text)

    def test_domain_rdap_failure_keeps_ip_result_as_partial(self):
        ip_data = {
            "startAddress": "8.8.4.0",
            "endAddress": "8.8.4.255",
            "name": "EXAMPLE-NET",
            "entities": [],
        }
        with patch.object(
            service_whois,
            "cari_rdap_domain",
            side_effect=ValueError("RDAP domain 'example.com' gagal mengambil data registrasi: HTTP 404"),
        ), patch.object(
            service_whois, "cari_ip_asli_pakai_doh",
            return_value=("8.8.4.4", "example.com"),
        ), patch.object(service_whois, "cari_rdap_ip", return_value=ip_data), \
                patch.object(service_whois, "cari_info_asn_ip", return_value={
                    "asn": "AS64500",
                    "prefix": "8.8.4.0/24",
                    "rdap": {"name": "Example Organization", "entities": []},
                }):
            result = service_whois.cek_input("example.com")

        self.assertEqual(result["tipe"], "Domain")
        self.assertEqual(result["registrar"], "-")
        self.assertIn("gagal mengambil data registrasi", result["domain_error"])
        self.assertEqual(result["ip"], "8.8.4.4")
        self.assertEqual(result["ip_info"]["prefix_bgp"], "8.8.4.0/24")

    def test_domain_and_ip_failure_raises_combined_error(self):
        with patch.object(
            service_whois,
            "cari_rdap_domain",
            side_effect=ValueError("RDAP domain 'example.com' gagal mengambil data registrasi: HTTP 404"),
        ), patch.object(
            service_whois, "cari_ip_asli_pakai_doh",
            side_effect=ValueError("Tidak bisa cari IP asli pakai DoH"),
        ):
            with self.assertRaisesRegex(
                ValueError, "RDAP domain.*Data IP juga tidak tersedia"
            ):
                service_whois.cek_input("example.com")

    def test_route_displays_domain_rdap_error_without_ip_result(self):
        message = "RDAP domain 'example.com' gagal mengambil data registrasi: HTTP 404"
        with patch.object(whois_router, "cek_input", side_effect=ValueError(message)):
            response = TestClient(app).post("/ip/whois", data={"target": "example.com"})

        self.assertEqual(response.status_code, 200)
        self.assertIn(message, html.unescape(response.text))
        self.assertNotIn("Informasi IP Terkait", response.text)
        self.assertNotIn("Hasil: example.com", response.text)



class WhoisAuditScopeTests(unittest.TestCase):
    def setUp(self):
        service_whois.bersihkan_cache_bootstrap()

    def tearDown(self):
        service_whois.bersihkan_cache_bootstrap()

    def test_registered_domain_reduction(self):
        cases = {
            "example.com": "example.com",
            "www.example.com": "example.com",
            "a.b.c.example.com": "example.com",
            "https://www.example.com/path?x=1": "example.com",
            "www.example.co.id": "example.co.id",
            "a.b.example.co.id": "example.co.id",
            "example.sch.id": "example.sch.id",
            "www.example.co.uk": "example.co.uk",
            "www.example.com.au": "example.com.au",
            "www.example.co.jp": "example.co.jp",
            "www.example.com.br": "example.com.br",
            "www.user.github.io": "user.github.io",
            "user.github.io": "user.github.io",
            "github.io": "github.io",
            "www.example.k12.ca.us": "example.k12.ca.us",
        }
        for host, expected in cases.items():
            with self.subTest(host=host):
                self.assertEqual(service_whois.domain_terdaftar(host), expected)

    def test_public_suffix_alone_is_rejected(self):
        for host in ("co.id", "co.uk", "com.au"):
            with self.subTest(host=host):
                with self.assertRaisesRegex(ValueError, "suffix publik"):
                    service_whois.domain_terdaftar(host)

    def test_subdomain_rdap_query_uses_registered_domain(self):
        bootstrap = {"services": [[["id"], ["https://rdap.example/"]]]}
        with patch.object(
            service_whois, "ambil_json_rdap",
            side_effect=[bootstrap, contoh_data_domain()],
        ) as ambil:
            service_whois.cari_rdap_domain("www.example.co.id")

        self.assertEqual(
            ambil.call_args_list[1].args[0],
            "https://rdap.example/domain/example.co.id",
        )

    def test_subdomain_input_resolves_host_but_rules_registered_domain(self):
        ip_data = {
            "startAddress": "8.8.4.0",
            "endAddress": "8.8.4.255",
            "name": "EXAMPLE-NET",
            "entities": [],
        }
        with patch.object(
            service_whois, "cari_rdap_domain",
            return_value=contoh_data_domain(),
        ) as rdap_domain, patch.object(
            service_whois, "cari_ip_asli_pakai_doh",
            return_value=("8.8.4.4", "www.example.co.id"),
        ) as doh, patch.object(
            service_whois, "cari_rdap_ip", return_value=ip_data,
        ), patch.object(service_whois, "cari_info_asn_ip", return_value={
            "asn": "AS64500",
            "prefix": "8.8.4.0/24",
            "rdap": {"name": "Example Organization", "entities": []},
        }):
            result = service_whois.cek_input("www.example.co.id")

        rdap_domain.assert_called_once_with("example.co.id")
        doh.assert_called_once_with("www.example.co.id")
        self.assertEqual(result["domain_input"], "www.example.co.id")
        self.assertEqual(result["domain_terdaftar"], "example.co.id")
        self.assertEqual(
            result["rule_openclash"], "DOMAIN-SUFFIX,example.co.id,PROXY"
        )
        self.assertIn("direduksi ke domain terdaftar", result["catatan_domain"])

    def test_non_public_ip_input_never_reaches_external_lookup(self):
        non_public = [
            "10.0.0.1", "172.16.0.1", "192.168.1.1", "fd00::1",
            "127.0.0.1", "::1", "169.254.1.1", "fe80::1",
            "240.0.0.1", "255.255.255.255", "0.0.0.0", "::",
            "192.0.2.1", "198.51.100.1", "203.0.113.1", "2001:db8::1",
            "198.18.0.1", "198.19.255.1", "100.64.0.1",
            "224.0.0.1", "ff02::1", "::ffff:192.168.1.1",
        ]
        for ip in non_public:
            with self.subTest(ip=ip), patch.object(
                service_whois, "cari_rdap_ip"
            ) as rdap_ip, patch.object(
                service_whois, "cari_info_asn_ip"
            ) as info_asn, patch.object(
                service_whois, "ambil_json_rdap"
            ) as ambil:
                with self.assertRaisesRegex(
                    ValueError, "tidak dikirim ke RDAP/RIPEstat"
                ):
                    service_whois.cek_input(ip)
                rdap_ip.assert_not_called()
                info_asn.assert_not_called()
                ambil.assert_not_called()

    def test_non_public_ip_rejected_inside_rdap_and_ripestat_helpers(self):
        for ip in ("192.168.1.1", "198.19.0.1", "203.0.113.9", "fe80::1"):
            with self.subTest(ip=ip), patch.object(
                service_whois, "ambil_json_rdap"
            ) as ambil:
                with self.assertRaises(ValueError):
                    service_whois.cari_rdap_ip(ip)
                with self.assertRaises(ValueError):
                    service_whois.cari_info_asn_ip(ip)
                ambil.assert_not_called()

    def test_doh_skips_non_public_answers(self):
        results = [
            {"success": True, "status": "NOERROR",
             "records": [{"type": "A", "data": "198.19.0.10"},
                         {"type": "A", "data": "192.168.1.1"}]},
            {"success": True, "status": "NOERROR",
             "records": [{"type": "A", "data": "203.0.113.4"},
                         {"type": "A", "data": "8.8.4.4"}]},
        ]
        with patch.object(
            service_whois, "_lookup_resolver", side_effect=results
        ):
            ip, _ = service_whois.cari_ip_asli_pakai_doh("example.com")
        self.assertEqual(ip, "8.8.4.4")

    def test_doh_only_non_public_answers_fail(self):
        result = {
            "success": True, "status": "NOERROR",
            "records": [{"type": "A", "data": "198.18.0.10"}],
        }
        empty = {"success": True, "status": "NOERROR", "records": []}
        with patch.object(
            service_whois, "_lookup_resolver",
            side_effect=[result, result, empty, empty],
        ):
            with self.assertRaisesRegex(ValueError, "tidak dikirim"):
                service_whois.cari_ip_asli_pakai_doh("example.com")

    def test_aaaa_only_domain_is_supported(self):
        empty = {"success": True, "status": "NOERROR", "records": []}
        aaaa = {
            "success": True, "status": "NOERROR",
            "records": [{"type": "AAAA", "data": "2606:4700:4700::1111"}],
        }
        with patch.object(
            service_whois, "_lookup_resolver",
            side_effect=[empty, empty, aaaa],
        ) as lookup:
            ip, domain = service_whois.cari_ip_asli_pakai_doh("example.com")

        self.assertEqual(ip, "2606:4700:4700::1111")
        self.assertEqual(domain, "example.com")
        self.assertEqual(
            [call.args[2] for call in lookup.call_args_list],
            ["A", "A", "AAAA"],
        )

    def test_bootstrap_is_cached_across_domain_lookups(self):
        bootstrap = {"services": [[["com"], ["https://rdap.example/"]]]}
        responses = [bootstrap, contoh_data_domain(), contoh_data_domain()]
        with patch.object(
            service_whois, "ambil_json_rdap", side_effect=responses
        ) as ambil:
            service_whois.cari_rdap_domain("example.com")
            service_whois.cari_rdap_domain("www.example.com")

        urls = [call.args[0] for call in ambil.call_args_list]
        self.assertEqual(urls.count(service_whois.RDAP_DOMAIN_BOOTSTRAP), 1)
        self.assertEqual(len(urls), 3)

    def test_bootstrap_failure_is_not_cached_and_stale_copy_is_used(self):
        bootstrap = {"services": [[["com"], ["https://rdap.example/"]]]}
        with patch.object(
            service_whois, "ambil_json_rdap",
            side_effect=[ValueError("gagal"), bootstrap],
        ) as ambil:
            with self.assertRaises(ValueError):
                service_whois._ambil_bootstrap_iana(
                    service_whois.RDAP_DOMAIN_BOOTSTRAP
                )
            data = service_whois._ambil_bootstrap_iana(
                service_whois.RDAP_DOMAIN_BOOTSTRAP
            )
        self.assertEqual(data, bootstrap)
        self.assertEqual(ambil.call_count, 2)

        # Kedaluwarsa + refresh gagal: salinan lama tetap dipakai.
        url = service_whois.RDAP_DOMAIN_BOOTSTRAP
        service_whois._bootstrap_cache[url] = (0, bootstrap)
        with patch.object(
            service_whois, "ambil_json_rdap", side_effect=ValueError("gagal")
        ):
            self.assertEqual(
                service_whois._ambil_bootstrap_iana(url), bootstrap
            )

    def test_ip_rdap_failure_keeps_asn_and_bgp_prefix(self):
        with patch.object(
            service_whois, "cari_rdap_ip",
            side_effect=ValueError("RDAP IP gagal"),
        ), patch.object(service_whois, "cari_info_asn_ip", return_value={
            "asn": "AS64500",
            "prefix": "8.8.8.0/24",
            "rdap": {"name": "Example Organization", "entities": []},
        }):
            result = service_whois.cek_input("8.8.8.8")

        self.assertEqual(result["asn"], "AS64500")
        self.assertEqual(result["prefix_bgp"], "8.8.8.0/24")
        self.assertEqual(result["organisasi"], "Example Organization")
        self.assertIn("RDAP IP gagal", result["rdap_error"])

    def test_domain_ip_rdap_failure_keeps_ip_asn_and_prefix(self):
        with patch.object(
            service_whois, "cari_rdap_domain",
            return_value=contoh_data_domain(),
        ), patch.object(
            service_whois, "cari_ip_asli_pakai_doh",
            return_value=("8.8.4.4", "example.com"),
        ), patch.object(
            service_whois, "cari_rdap_ip",
            side_effect=ValueError("RDAP IP gagal"),
        ), patch.object(service_whois, "cari_info_asn_ip", return_value={
            "asn": "AS64500",
            "prefix": "8.8.4.0/24",
            "rdap": {"name": "Example Organization", "entities": []},
        }):
            result = service_whois.cek_input("example.com")

        self.assertEqual(result["registrar"], "Example Registrar")
        self.assertEqual(result["ip"], "8.8.4.4")
        self.assertEqual(result["ip_info"]["asn"], "AS64500")
        self.assertEqual(result["ip_info"]["prefix_bgp"], "8.8.4.0/24")
        self.assertIn("RDAP IP gagal", result["ip_info"]["rdap_error"])

    def test_domain_registration_kept_when_doh_fails(self):
        with patch.object(
            service_whois, "cari_rdap_domain",
            return_value=contoh_data_domain(),
        ), patch.object(
            service_whois, "cari_ip_asli_pakai_doh",
            side_effect=ValueError("DoH gagal"),
        ):
            result = service_whois.cek_input("example.com")

        self.assertEqual(result["registrar"], "Example Registrar")
        self.assertIn("DoH gagal", result["ip_error"])
        self.assertNotIn("ip_info", result)

    def test_asn_rdap_failure_keeps_ripestat_asn_and_prefix(self):
        responses = [{"data": {"asns": [64500], "prefix": "8.8.8.0/24"}}]
        with patch.object(
            service_whois, "ambil_json_rdap", side_effect=responses
        ), patch.object(
            service_whois, "cari_rdap_asn",
            side_effect=ValueError("RDAP ASN gagal"),
        ):
            result = service_whois.cari_info_asn_ip("8.8.8.8")

        self.assertEqual(result["asn"], "AS64500")
        self.assertEqual(result["prefix"], "8.8.8.0/24")
        self.assertIn("RDAP ASN gagal", result["asn_error"])


    def test_aaaa_only_domain_flows_through_cek_input(self):
        ip_data = {
            "startAddress": "2606:4700:4700::",
            "endAddress": "2606:4700:4700::ffff",
            "name": "EXAMPLE-V6",
            "entities": [],
        }
        with patch.object(
            service_whois, "cari_rdap_domain",
            return_value=contoh_data_domain(),
        ), patch.object(
            service_whois, "cari_ip_asli_pakai_doh",
            return_value=("2606:4700:4700::1111", "example.com"),
        ), patch.object(
            service_whois, "cari_rdap_ip", return_value=ip_data,
        ), patch.object(service_whois, "cari_info_asn_ip", return_value={
            "asn": "AS64500",
            "prefix": "2606:4700:4700::/112",
            "rdap": {"name": "Example Organization", "entities": []},
        }):
            result = service_whois.cek_input("example.com")

        self.assertEqual(result["ip"], "2606:4700:4700::1111")
        self.assertEqual(
            result["ip_info"]["prefix_bgp"], "2606:4700:4700::/112"
        )
        self.assertEqual(
            result["ip_info"]["rule_openclash_cidr"],
            ["IP-CIDR6,2606:4700:4700::/112,PROXY,no-resolve"],
        )

    def test_private_ip_route_shows_rejection_without_lookup(self):
        response = TestClient(app).post(
            "/ip/whois", data={"target": "192.168.1.1"}
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("tidak dikirim ke RDAP/RIPEstat", response.text)
        self.assertNotIn("Informasi IP Terkait: 192.168.1.1", response.text)

    def test_partial_domain_route_displays_notes_and_prefix(self):
        result = {
            "tipe": "Domain",
            "domain": "example.co.id",
            "domain_input": "www.example.co.id",
            "catatan_domain": (
                "Input www.example.co.id direduksi ke domain terdaftar "
                "example.co.id untuk RDAP dan rule DOMAIN-SUFFIX."
            ),
            "domain_error": "RDAP domain gagal",
            "registrar": "-",
            "dibuat": "-",
            "expired": "-",
            "update_terakhir": "-",
            "nameserver": "-",
            "status": "-",
            "abuse": "-",
            "rule_openclash": "DOMAIN-SUFFIX,example.co.id,PROXY",
            "ip": "8.8.4.4",
            "ip_info": {
                "asn": "AS64500",
                "prefix_bgp": "8.8.4.0/24",
                "organisasi": "Example Org",
                "lokasi": "-",
                "cidr": "-",
                "net_range": "-",
                "nama_network": "-",
                "owner": "-",
                "negara": "-",
                "rdap_error": "Data RDAP IP tidak tersedia: gagal",
                "rule_openclash_cidr": [
                    "IP-CIDR,8.8.4.4/32,PROXY,no-resolve"
                ],
            },
        }
        with patch.object(whois_router, "cek_input", return_value=result):
            response = TestClient(app).post(
                "/ip/whois", data={"target": "www.example.co.id"}
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn("direduksi ke domain terdaftar", response.text)
        self.assertIn("Data registrasi domain tidak tersedia", response.text)
        self.assertIn("Prefix BGP (RIPEstat)", response.text)
        self.assertIn("8.8.4.0/24", response.text)
        self.assertIn("Data RDAP IP tidak tersedia", response.text)


if __name__ == "__main__":
    unittest.main()
