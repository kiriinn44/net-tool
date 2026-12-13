import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from main import app
from tools.DNS.dns_lookup.service_dns import lookup_dns


LOOKUP_RESOLVER = "tools.DNS.dns_lookup.service_dns._lookup_resolver"


def resolver_result(name, records, success=True, status="NOERROR - query DNS berhasil."):
    return {
        "resolver": name,
        "status": status,
        "records": records,
        "success": success,
    }


def dns_record(record_type, data, name="example.com.", ttl=300):
    return {
        "name": name,
        "type": record_type,
        "ttl": ttl,
        "data": data,
    }


class DnsLookupTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    @patch(LOOKUP_RESOLVER)
    def test_domain_lookup_returns_matching_dns_data(self, mock_lookup):
        def answer(resolver, query_name, query_type, **kwargs):
            resolver_name = resolver["name"]
            return resolver_result(
                resolver_name,
                [dns_record("A", "192.0.2.10", name=f"{query_name}.")],
            )

        mock_lookup.side_effect = answer

        result = lookup_dns("Example.COM.", "a")

        self.assertEqual(result["query_name"], "example.com")
        self.assertEqual(result["record_type"], "A")
        self.assertEqual(result["records"][0]["data"], "192.0.2.10")
        self.assertIn("IPv4", result["explanation"])
        self.assertEqual(result["resolver"], "Cloudflare DNS-over-HTTPS")
        self.assertEqual(result["global"]["propagated"], 5)
        self.assertEqual(result["global"]["percentage"], 100)
        self.assertEqual(mock_lookup.call_count, 5)

    @patch(LOOKUP_RESOLVER)
    def test_ip_input_automatically_uses_reverse_ptr_query(self, mock_lookup):
        def answer(resolver, query_name, query_type, **kwargs):
            resolver_name = resolver["name"]
            self.assertEqual(query_name, "8.8.8.8.in-addr.arpa")
            self.assertEqual(query_type, "PTR")
            return resolver_result(
                resolver_name,
                [
                    dns_record(
                        "PTR",
                        "dns.google.",
                        name="8.8.8.8.in-addr.arpa.",
                        ttl=60,
                    )
                ],
            )

        mock_lookup.side_effect = answer

        result = lookup_dns("8.8.8.8", "A")

        self.assertEqual(result["query_name"], "8.8.8.8.in-addr.arpa")
        self.assertEqual(result["record_type"], "PTR")
        self.assertEqual(result["records"][0]["type"], "PTR")
        self.assertEqual(mock_lookup.call_count, 5)

    @patch(LOOKUP_RESOLVER)
    def test_reports_nxdomain_without_treating_it_as_transport_error(self, mock_lookup):
        def answer(resolver, query_name, query_type, **kwargs):
            resolver_name = resolver["name"]
            return resolver_result(
                resolver_name,
                [],
                success=False,
                status="NXDOMAIN - nama domain tidak ditemukan.",
            )

        mock_lookup.side_effect = answer

        result = lookup_dns("missing.example", "AAAA")

        self.assertIn("NXDOMAIN", result["status"])
        self.assertEqual(result["records"], [])
        self.assertEqual(result["global"]["propagated"], 0)
        self.assertEqual(mock_lookup.call_count, 5)

    @patch(LOOKUP_RESOLVER)
    def test_uses_first_successful_resolver_when_cloudflare_is_unavailable(
        self,
        mock_lookup,
    ):
        def answer(resolver, query_name, query_type, **kwargs):
            resolver_name = resolver["name"]
            if resolver_name == "Cloudflare DNS-over-HTTPS":
                return resolver_result(
                    resolver_name,
                    [],
                    success=False,
                    status="Query gagal: resolver unavailable",
                )
            return resolver_result(
                resolver_name,
                [dns_record("A", "192.0.2.10")],
            )

        mock_lookup.side_effect = answer

        result = lookup_dns("example.com", "A")

        self.assertEqual(result["resolver"], "Google DNS-over-HTTPS")
        self.assertEqual(result["global"]["propagated"], 4)
        self.assertEqual(mock_lookup.call_count, 5)

    @patch(LOOKUP_RESOLVER)
    def test_reports_error_when_all_resolvers_are_unavailable(self, mock_lookup):
        def answer(resolver, query_name, query_type, **kwargs):
            resolver_name = resolver["name"]
            return resolver_result(
                resolver_name,
                [],
                success=False,
                status="Query gagal: network unavailable",
            )

        mock_lookup.side_effect = answer

        result = lookup_dns("example.com", "A")

        self.assertEqual(result["resolver"], "Cloudflare DNS-over-HTTPS")
        self.assertIn("network unavailable", result["status"])
        self.assertEqual(result["records"], [])
        self.assertEqual(result["global"]["propagated"], 0)
        self.assertEqual(result["global"]["percentage"], 0)
        self.assertEqual(mock_lookup.call_count, 5)

    def test_rejects_invalid_record_type(self):
        with self.assertRaisesRegex(ValueError, "tidak didukung"):
            lookup_dns("example.com", "ANY")

    @patch(LOOKUP_RESOLVER)
    def test_route_is_listed_in_dns_sidebar_and_renders_learning_content(
        self,
        mock_lookup,
    ):
        def answer(resolver, query_name, query_type, **kwargs):
            resolver_name = resolver["name"]
            return resolver_result(
                resolver_name,
                [dns_record("A", "192.0.2.10")],
            )

        mock_lookup.side_effect = answer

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
        self.assertIn('data-group="Tool:DNS"', response.text)
        self.assertIn('data-group="Tool:IP"', response.text)
        self.assertIn("dns-lookup-results", response.text)
        self.assertIn("dns-ip", response.text)
        self.assertIn("dns-record-types", response.text)


if __name__ == "__main__":
    unittest.main()
