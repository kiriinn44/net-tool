import struct
import unittest
from unittest.mock import MagicMock, patch

import httpx

from fastapi.testclient import TestClient

from main import app
from tools.DNS.dns_lookup.service_dns import (
    DOH_RESOLVERS,
    _encode_dns_query,
    _parse_dns_wire_response,
    _request_doh,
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

    def test_normalizes_protocol_spaces_and_path_but_keeps_www(self):
        # www adalah hostname berbeda dari domain telanjang, jadi
        # tidak boleh dibuang saat normalisasi.
        self.assertEqual(
            normalisasi_domain(" https://www.Example.com /docs "),
            "www.example.com",
        )
        self.assertEqual(
            normalisasi_domain("https://Example.com/docs"),
            "example.com",
        )

    @patch(LOOKUP_RESOLVER)
    def test_compares_all_five_resolvers_and_builds_consensus(self, mock_query):
        def answer(resolver, domain, record_type, **kwargs):
            resolver_name = resolver["name"]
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

        self.assertEqual(result["domain"], "www.example.com")
        self.assertEqual(len(result["resolvers"]), 5)
        self.assertEqual(result["tersebar"], 4)
        self.assertEqual(result["warna"], "yellow")
        self.assertEqual(result["berbeda"], 1)
        self.assertEqual(result["gagal"], 0)
        self.assertEqual(result["tanpa_record"], 0)
        self.assertEqual(result["persentase"], 80)
        self.assertIn("Sudah tersebar ke 4 dari 5 resolver", result["kesimpulan"])
        self.assertIn("1 resolver masih memberi jawaban berbeda", result["kesimpulan"])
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
        def answer(resolver, domain, record_type, **kwargs):
            resolver_name = resolver["name"]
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

    def test_doh_uses_bootstrap_ip_sni_and_no_system_proxy(self):
        for resolver in DOH_RESOLVERS:
            client = MagicMock()
            response = client.__enter__.return_value.stream.return_value.__enter__.return_value
            response.iter_bytes.return_value = [b"ok"]
            with patch(
                "tools.DNS.dns_lookup.service_dns.httpx.Client",
                return_value=client,
            ) as mock_client:
                content = _request_doh(
                    resolver,
                    {"name": "example.com", "type": "A"},
                    "application/dns-json",
                )

            self.assertEqual(content, b"ok")
            mock_client.assert_called_once_with(
                http2=resolver["http2"],
                timeout=8,
                trust_env=False,
                proxy=None,
            )
            request = client.__enter__.return_value.stream.call_args
            self.assertEqual(
                request.args[1],
                f"https://{resolver['bootstrap_ips'][0]}{resolver['path']}",
            )
            self.assertEqual(request.kwargs["headers"]["Host"], resolver["hostname"])
            self.assertEqual(
                request.kwargs["extensions"],
                {"sni_hostname": resolver["hostname"]},
            )

    def test_doh_falls_back_to_second_bootstrap_ip(self):
        resolver = DOH_RESOLVERS[0]
        failed_client = MagicMock()
        failed_client.__enter__.return_value.stream.side_effect = httpx.ConnectError(
            "bootstrap pertama gagal"
        )
        success_client = MagicMock()
        response = success_client.__enter__.return_value.stream.return_value.__enter__.return_value
        response.iter_bytes.return_value = [b"ok"]

        with patch(
            "tools.DNS.dns_lookup.service_dns.httpx.Client",
            side_effect=[failed_client, success_client],
        ):
            content = _request_doh(
                resolver,
                {"name": "example.com", "type": "A"},
                "application/dns-json",
            )

        self.assertEqual(content, b"ok")
        second_request = success_client.__enter__.return_value.stream.call_args
        self.assertTrue(
            second_request.args[1].startswith(
                f"https://{resolver['bootstrap_ips'][1]}/"
            )
        )

    @patch(LOOKUP_RESOLVER)
    def test_route_renders_dns_results_and_category_sibling(self, mock_query):
        def answer(resolver, domain, record_type, **kwargs):
            resolver_name = resolver["name"]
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
        self.assertNotIn("AliDNS", response.text)
        self.assertIn("www.example.com", response.text)
        self.assertIn('data-group="Tool:DNS"', response.text)
        self.assertIn('data-group="Tool:IP"', response.text)


if __name__ == "__main__":
    unittest.main()
