import unittest
import urllib.error
from unittest.mock import patch

from fastapi.testclient import TestClient

from main import app
from tools.DNS.dns_lookup.service_dns import lookup_dns


class DnsLookupTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    @patch("tools.DNS.dns_lookup.service._ambil_json_dns")
    def test_domain_lookup_returns_matching_dns_data(self, mock_lookup):
        mock_lookup.return_value = {
            "Status": 0,
            "Answer": [
                {
                    "name": "example.com.",
                    "type": 1,
                    "TTL": 300,
                    "data": "192.0.2.10",
                }
            ],
        }

        result = lookup_dns("Example.COM.", "a")

        self.assertEqual(result["query_name"], "example.com")
        self.assertEqual(result["record_type"], "A")
        self.assertEqual(result["records"][0]["data"], "192.0.2.10")
        self.assertIn("IPv4", result["explanation"])
        mock_lookup.assert_called_once()

    @patch("tools.DNS.dns_lookup.service._ambil_json_dns")
    def test_ip_input_automatically_uses_reverse_ptr_query(self, mock_lookup):
        mock_lookup.return_value = {
            "Status": 0,
            "Answer": [
                {
                    "name": "8.8.8.8.in-addr.arpa.",
                    "type": 12,
                    "TTL": 60,
                    "data": "dns.google.",
                }
            ],
        }

        result = lookup_dns("8.8.8.8", "A")

        self.assertEqual(result["query_name"], "8.8.8.8.in-addr.arpa")
        self.assertEqual(result["record_type"], "PTR")
        self.assertEqual(result["records"][0]["type"], "PTR")

    @patch("tools.DNS.dns_lookup.service._ambil_json_dns")
    def test_reports_nxdomain_without_treating_it_as_transport_error(self, mock_lookup):
        mock_lookup.return_value = {"Status": 3, "Answer": []}

        result = lookup_dns("missing.example", "AAAA")

        self.assertIn("NXDOMAIN", result["status"])
        self.assertEqual(result["records"], [])

    @patch("tools.DNS.dns_lookup.service._ambil_json_dns")
    def test_falls_back_to_google_when_cloudflare_is_unavailable(self, mock_lookup):
        mock_lookup.side_effect = [
            urllib.error.URLError("resolver unavailable"),
            {"Status": 0, "Answer": []},
        ]

        result = lookup_dns("example.com", "A")

        self.assertEqual(result["resolver"], "Google DNS-over-HTTPS")
        self.assertEqual(mock_lookup.call_count, 2)

    @patch("tools.DNS.dns_lookup.service._ambil_json_dns")
    def test_reports_error_when_all_resolvers_are_unavailable(self, mock_lookup):
        mock_lookup.side_effect = urllib.error.URLError("network unavailable")

        with self.assertRaisesRegex(ValueError, "semua resolver"):
            lookup_dns("example.com", "A")

        self.assertEqual(mock_lookup.call_count, 2)

    def test_rejects_invalid_record_type(self):
        with self.assertRaisesRegex(ValueError, "tidak didukung"):
            lookup_dns("example.com", "ANY")

    @patch("tools.DNS.dns_lookup.service._ambil_json_dns")
    def test_route_is_listed_in_dns_sidebar_and_renders_learning_content(self, mock_lookup):
        mock_lookup.return_value = {
            "Status": 0,
            "Answer": [
                {
                    "name": "example.com.",
                    "type": 1,
                    "TTL": 300,
                    "data": "192.0.2.10",
                }
            ],
        }

        response = self.client.post(
            "/dns/dns-lookup",
            data={"target": "example.com", "record_type": "A"},
        )
        home = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn("192.0.2.10", response.text)
        self.assertIn("Belajar jenis DNS record", response.text)
        self.assertIn("DNS Lookup", home.text)
        self.assertIn("DNS Lookup", response.text)
        self.assertIn('<p class="parent-title">DNS</p>', response.text)
        self.assertIn('<p class="parent-title">IP</p>', response.text)
        self.assertIn("dns-lookup-results", response.text)
        self.assertIn("dns-ip", response.text)
        self.assertIn("dns-record-types", response.text)


if __name__ == "__main__":
    unittest.main()
