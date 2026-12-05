import struct
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from main import app
from tools.DNS.dns_propagation.service_dns_propagation import (
    RESOLVERS,
    _buat_query_dns,
    _parse_dns_message,
    _query_json_resolver,
    _query_wire_resolver,
    cek_propagasi_dns,
    normalisasi_domain,
)


class DnsPropagationTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_normalizes_protocol_www_spaces_and_path(self):
        self.assertEqual(
            normalisasi_domain(" https://www.Example.com /docs "),
            "example.com",
        )

    @patch("tools.DNS.dns_propagation.service._query_resolver")
    def test_compares_all_five_resolvers_and_builds_consensus(self, mock_query):
        def answer(resolver, domain, record_type):
            address = (
                "192.0.2.1"
                if resolver["name"] != "OpenDNS"
                else "192.0.2.2"
            )
            return {
                "status": "NOERROR",
                "records": [{"type": "A", "data": address}],
            }

        mock_query.side_effect = answer

        result = cek_propagasi_dns("https://www.Example.com/", "a")

        self.assertEqual(result["domain"], "example.com")
        self.assertEqual(len(result["resolvers"]), 5)
        self.assertEqual(result["tersebar"], 4)
        self.assertEqual(result["warna"], "yellow")
        self.assertEqual(result["kesimpulan"], "Sudah tersebar ke 4 dari 5 resolver")
        self.assertEqual(
            [item["status"] for item in result["resolvers"]],
            ["Sesuai", "Sesuai", "Sesuai", "Berbeda", "Sesuai"],
        )
        self.assertEqual(mock_query.call_count, 5)

    @patch("tools.DNS.dns_propagation.service._query_resolver")
    def test_marks_timeout_as_failed_without_stopping_other_resolvers(self, mock_query):
        def answer(resolver, domain, record_type):
            if resolver["name"] == "Quad9":
                raise TimeoutError("timed out")
            return {
                "status": "NOERROR",
                "records": [{"type": "NS", "data": "ns.example.com"}],
            }

        mock_query.side_effect = answer

        result = cek_propagasi_dns("example.com", "NS")

        quad9 = next(item for item in result["resolvers"] if item["resolver"] == "Quad9")
        self.assertEqual(quad9["status"], "Gagal")
        self.assertIn("timed out", quad9["detail"])
        self.assertEqual(result["tersebar"], 4)

    def test_builds_and_parses_binary_doh_answer(self):
        identifier, query = _buat_query_dns("example.com", "A")
        question = query[12:]
        answer = (
            b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 60, 4)
            + b"\xc0\x00\x02\x2a"
        )
        response = (
            struct.pack("!HHHHHH", identifier, 0x8180, 1, 1, 0, 0)
            + question
            + answer
        )

        result = _parse_dns_message(response, identifier)

        self.assertEqual(result["status"], "NOERROR")
        self.assertEqual(result["records"], [{"type": "A", "data": "192.0.2.42"}])

    @patch("tools.DNS.dns_propagation.service._ambil_dns_message")
    @patch("tools.DNS.dns_propagation.service.ambil_json_dns")
    def test_uses_five_second_timeout_for_json_and_wire_doh(
        self,
        mock_json,
        mock_wire,
    ):
        mock_json.return_value = {"Status": 0, "Answer": []}
        mock_wire.return_value = b""

        _query_json_resolver(RESOLVERS[0], "example.com", "A")
        mock_json.assert_called_once()
        self.assertEqual(mock_json.call_args.kwargs["timeout"], 5)

        with patch(
            "tools.DNS.dns_propagation.service._parse_dns_message",
            return_value={"status": "NOERROR", "records": []},
        ):
            _query_wire_resolver(RESOLVERS[2], "example.com", "A")
        self.assertEqual(mock_wire.call_args.args[2], 5)

    @patch("tools.DNS.dns_propagation.service._query_resolver")
    def test_route_renders_dns_results_and_category_sibling(self, mock_query):
        mock_query.return_value = {
            "status": "NOERROR",
            "records": [{"type": "A", "data": "192.0.2.10"}],
        }

        response = self.client.post(
            "/dns/dns-propagation",
            data={
                "target": "https://www.example.com",
                "record_type": "A",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("Sudah tersebar ke 5 dari 5 resolver", response.text)
        self.assertIn("Cloudflare", response.text)
        self.assertIn("AliDNS", response.text)
        self.assertIn('<p class="parent-title">DNS</p>', response.text)
        self.assertIn('<p class="parent-title">IP</p>', response.text)


if __name__ == "__main__":
    unittest.main()
