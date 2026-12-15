import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from main import app
from tools.DNS.reverse_dns.service_reverse_dns import reverse_lookup
from tools.DNS.subdomain_finder.service_subdomain_finder import (
    COMMON_SUBDOMAINS,
    find_subdomains,
)


class NewDnsToolsTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    @patch("tools.DNS.reverse_dns.service_reverse_dns.lookup_via_direct_doh")
    def test_reverse_lookup_returns_ptr_hostname(self, mock_lookup):
        mock_lookup.return_value = {
            "resolver": "Cloudflare DNS-over-HTTPS",
            "status": "NOERROR - query DNS berhasil.",
            "success": True,
            "records": [{"type": "PTR", "data": "dns.example."}],
        }

        result = reverse_lookup("185.199.108.153")

        self.assertEqual(result["ip"], "185.199.108.153")
        self.assertEqual(result["hostname"], "dns.example")
        self.assertEqual(result["status"], "Ditemukan")
        mock_lookup.assert_called_once_with(
            "153.108.199.185.in-addr.arpa", "PTR"
        )

    def test_reverse_lookup_rejects_invalid_ip(self):
        with self.assertRaisesRegex(ValueError, "alamat IPv4 atau IPv6"):
            reverse_lookup("not-an-ip")

    @patch(
        "tools.DNS.subdomain_finder.service_subdomain_finder"
        ".lookup_via_direct_doh"
    )
    def test_subdomain_finder_checks_thirty_names_and_returns_live_only(self, mock_lookup):
        def answer(name, record_type, deadline=None):
            if name == "www.example.com" and record_type == "A":
                return {
                    "resolver": "Cloudflare DNS-over-HTTPS",
                    "status": "NOERROR - query DNS berhasil.",
                    "status_code": 0,
                    "success": True,
                    "records": [{"type": "A", "data": "192.0.2.10"}],
                }
            return {
                "resolver": "Cloudflare DNS-over-HTTPS",
                "status": "NOERROR - query DNS berhasil.",
                "status_code": 0,
                "success": True,
                "records": [],
            }

        mock_lookup.side_effect = answer

        result = find_subdomains("Example.com")

        self.assertEqual(len(COMMON_SUBDOMAINS), 30)
        self.assertEqual(result["checked"], 30)
        self.assertEqual(len(result["found"]), 1)
        self.assertEqual(result["found"][0]["subdomain"], "www.example.com")
        self.assertEqual(result["found"][0]["addresses"], ["192.0.2.10"])
        self.assertEqual(result["found"][0]["status"], "Hidup")
        self.assertEqual(result["absent"], 29)
        self.assertEqual(result["error_count"], 0)
        self.assertFalse(result["wildcard"]["detected"])

    def test_subdomain_finder_rejects_ip_address(self):
        with self.assertRaisesRegex(ValueError, "bukan alamat IP"):
            find_subdomains("192.0.2.1")

    def test_all_new_tools_are_routed_and_listed_after_dns_propagation(self):
        pages = {
            "/dns/reverse-dns": "Reverse DNS Lookup",
            "/dns/dns-leak": "Mulai Tes Kebocoran",
            "/dns/subdomain-finder": "Subdomain Finder",
        }
        home = self.client.get("/")
        sidebar_links = [
            "/dns/dns-lookup",
            "/dns/dns-propagation",
            "/dns/reverse-dns",
            "/dns/dns-leak",
            "/dns/subdomain-finder",
        ]
        positions = [home.text.index(f'href="{url}"') for url in sidebar_links]

        self.assertEqual(positions, sorted(positions))
        for path, content in pages.items():
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)
            self.assertIn(content, response.text)

    def test_dns_leak_page_discloses_external_provider(self):
        response = self.client.get("/dns/dns-leak")

        self.assertIn("Bash.ws", response.text)
        self.assertIn("IP publik dan metadata resolver", response.text)
        self.assertIn('fetchWithTimeout("/dns/dns-leak/id"', response.text)
        self.assertIn('"/dnsleak/test/" + runId + "?json"', response.text)
        self.assertNotIn("checkrun", response.text)

    @patch("tools.DNS.dns_leak.router.ambil_run_id", return_value="0123456789abcdef")
    def test_dns_leak_id_endpoint_returns_run_id(self, mock_ambil):
        response = self.client.post("/dns/dns-leak/id")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"run_id": "0123456789abcdef"})
        mock_ambil.assert_called_once_with()

    @patch(
        "tools.DNS.dns_leak.router.ambil_run_id",
        side_effect=ValueError("Gagal mengambil sesi tes dari Bash.ws."),
    )
    def test_dns_leak_id_endpoint_reports_provider_failure(self, mock_ambil):
        response = self.client.post("/dns/dns-leak/id")

        self.assertEqual(response.status_code, 502)
        self.assertEqual(
            response.json(),
            {"detail": "Gagal mengambil sesi tes dari Bash.ws."},
        )


if __name__ == "__main__":
    unittest.main()
