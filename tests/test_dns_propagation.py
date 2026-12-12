import struct
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from main import app
from tools.DNS.dns_lookup.service_dns import (
    _ambil_dns_wire,
    _ambil_dns_wire_http2,
    _encode_dns_query,
    _parse_dns_wire_response,
    ambil_json_dns,
)
from tools.DNS.dns_propagation.service_dns_propagation import (
    RESOLVERS,
    cek_propagasi_dns,
    normalisasi_domain,
)


LOOKUP_RESOLVER = (
    "tools.DNS.dns_propagation.service_dns_propagation._lookup_resolver"
)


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


def wire_response():
    query = _encode_dns_query("example.com", "A")
    question = query[12:]
    answer = (
        b"\xc0\x0c"
        + struct.pack("!HHIH", 1, 1, 60, 4)
        + b"\xc0\x00\x02\x2a"
    )
    return struct.pack("!HHHHHH", 0x4E54, 0x8180, 1, 1, 0, 0) + question + answer


class DnsPropagationTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_normalizes_protocol_www_spaces_and_path(self):
        self.assertEqual(
            normalisasi_domain(" https://www.Example.com /docs "),
            "example.com",
        )

    @patch(LOOKUP_RESOLVER)
    def test_compares_all_five_resolvers_and_builds_consensus(self, mock_query):
        def answer(resolver_name, endpoint, domain, record_type):
            address = (
                "192.0.2.1"
                if resolver_name != "OpenDNS"
                else "192.0.2.2"
            )
            return resolver_result(
                resolver_name,
                [dns_record("A", address)],
            )

        mock_query.side_effect = answer

        result = cek_propagasi_dns("https://www.Example.com/", "a")

        self.assertEqual(result["domain"], "example.com")
        self.assertEqual(len(result["resolvers"]), 5)
        self.assertEqual(result["tersebar"], 4)
        self.assertEqual(result["warna"], "yellow")
        self.assertEqual(result["kesimpulan"], "Sudah tersebar ke 4 dari 5 resolver")
        self.assertEqual(
            [item["resolver"] for item in result["resolvers"]],
            ["Cloudflare", "Google", "Quad9", "OpenDNS", "AdGuard"],
        )
        self.assertEqual(
            [item["status"] for item in result["resolvers"]],
            ["Sesuai", "Sesuai", "Sesuai", "Berbeda", "Sesuai"],
        )
        self.assertEqual(mock_query.call_count, 5)

    @patch(LOOKUP_RESOLVER)
    def test_marks_failed_resolver_without_stopping_other_resolvers(self, mock_query):
        def answer(resolver_name, endpoint, domain, record_type):
            if resolver_name == "Quad9":
                return resolver_result(
                    resolver_name,
                    [],
                    success=False,
                    status="Query gagal: timed out",
                )
            return resolver_result(
                resolver_name,
                [dns_record("NS", "ns.example.com.")],
            )

        mock_query.side_effect = answer

        result = cek_propagasi_dns("example.com", "NS")

        quad9 = next(item for item in result["resolvers"] if item["resolver"] == "Quad9")
        self.assertEqual(quad9["status"], "Gagal")
        self.assertIn("timed out", quad9["detail"])
        self.assertEqual(result["tersebar"], 4)

    def test_builds_and_parses_binary_doh_answer(self):
        result = _parse_dns_wire_response(wire_response())

        self.assertEqual(result["Status"], 0)
        self.assertEqual(
            result["Answer"],
            [
                {
                    "name": "example.com.",
                    "type": 1,
                    "TTL": 60,
                    "data": "192.0.2.42",
                }
            ],
        )

    def test_uses_eight_second_timeout_for_json_and_wire_doh(self):
        json_response = MagicMock()
        json_response.__enter__.return_value.read.return_value = (
            b'{"Status": 0, "Answer": []}'
        )
        with patch(
            "tools.DNS.dns_lookup.service_dns._urlopen_doh",
            return_value=json_response,
        ) as mock_urlopen:
            result = ambil_json_dns(
                "https://cloudflare-dns.com/dns-query?name=example.com&type=A",
                resolver_name="Cloudflare DNS-over-HTTPS",
            )

        self.assertEqual(result, {"Status": 0, "Answer": []})
        self.assertEqual(mock_urlopen.call_args.args[2], 8)

        wire = wire_response()
        wire_http_response = MagicMock()
        wire_http_response.__enter__.return_value.read.return_value = wire
        with patch(
            "tools.DNS.dns_lookup.service_dns._urlopen_doh",
            return_value=wire_http_response,
        ) as mock_urlopen:
            result = _ambil_dns_wire(
                RESOLVERS[3]["endpoint"],
                "example.com",
                "A",
                RESOLVERS[3]["name"],
            )

        self.assertEqual(result["Answer"][0]["data"], "192.0.2.42")
        self.assertEqual(mock_urlopen.call_args.args[2], 8)

        http2_client = MagicMock()
        http2_client.__enter__.return_value.get.return_value.content = wire
        with patch(
            "tools.DNS.dns_lookup.service_dns.httpx.Client",
            return_value=http2_client,
        ) as mock_client:
            result = _ambil_dns_wire_http2(
                RESOLVERS[2]["endpoint"],
                "example.com",
                "A",
            )

        self.assertEqual(result["Answer"][0]["data"], "192.0.2.42")
        mock_client.assert_called_once_with(http2=True, timeout=8)

    @patch(LOOKUP_RESOLVER)
    def test_route_renders_dns_results_and_category_sibling(self, mock_query):
        def answer(resolver_name, endpoint, domain, record_type):
            return resolver_result(
                resolver_name,
                [dns_record("A", "192.0.2.10")],
            )

        mock_query.side_effect = answer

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
        self.assertIn("AdGuard", response.text)
        self.assertIn('data-group="Tool:DNS"', response.text)
        self.assertIn('data-group="Tool:IP"', response.text)


if __name__ == "__main__":
    unittest.main()
