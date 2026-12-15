"""Test perilaku audit DNS: kesamaan record, wildcard, error vs kosong,
IP non-publik, dan logika JS DNS Leak."""

import json
import re
import shutil
import subprocess
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from external_limits import Deadline
from main import app
from tools.DNS.dns_lookup.service_dns import lookup_dns
from tools.DNS.dns_propagation.service_dns_propagation import cek_propagasi_dns
from tools.DNS.reverse_dns.service_reverse_dns import reverse_lookup
from tools.DNS.subdomain_finder.service_subdomain_finder import (
    _lookup_name,
    find_subdomains,
)

LOOKUP_RESOLVER = "tools.DNS.dns_lookup.service_dns._lookup_resolver"
PROPAGATION_RESOLVER = (
    "tools.DNS.dns_propagation.service_dns_propagation._lookup_resolver"
)
SUBDOMAIN_LOOKUP = (
    "tools.DNS.subdomain_finder.service_subdomain_finder.lookup_via_direct_doh"
)
REVERSE_LOOKUP = "tools.DNS.reverse_dns.service_reverse_dns.lookup_via_direct_doh"
DNS_LEAK_HTML = (
    Path(__file__).resolve().parents[1]
    / "tools" / "DNS" / "dns_leak" / "dns_leak.html"
)


def resolver_result(name, records, success=True,
                    status="NOERROR - query DNS berhasil.", status_code=0):
    return {
        "resolver": name,
        "status": status,
        "status_code": status_code,
        "records": records,
        "success": success,
    }


def dns_record(record_type, data, ttl=300):
    return {"name": "example.com.", "type": record_type, "ttl": ttl, "data": data}


def by_resolver(mapping):
    def answer(resolver, query_name, query_type, **kwargs):
        return mapping[resolver["name"]](resolver["name"])
    return answer


class DnsLookupEqualityTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    @patch(LOOKUP_RESOLVER)
    def test_percentage_counts_record_equality_not_noerror(self, mock_lookup):
        # NOERROR kosong pertama tidak boleh jadi hasil utama dan tidak
        # dihitung tersebar; yang dihitung hanya record yang sama
        # dengan konsensus (TTL berbeda tetap sama).
        mock_lookup.side_effect = by_resolver({
            "Cloudflare DNS-over-HTTPS": lambda n: resolver_result(n, []),
            "Google DNS-over-HTTPS": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.10", ttl=300)]),
            "Quad9": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.10", ttl=60)]),
            "OpenDNS": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.99")]),
            "AdGuard": lambda n: resolver_result(
                n, [], success=False,
                status="Query gagal: timed out", status_code=None),
        })

        result = lookup_dns("example.com", "A")
        global_result = result["global"]

        self.assertEqual(global_result["propagated"], 2)
        self.assertEqual(global_result["percentage"], 40)
        self.assertEqual(global_result["different"], 1)
        self.assertEqual(global_result["no_record"], 1)
        self.assertEqual(global_result["failed"], 1)
        self.assertEqual(result["resolver"], "Google DNS-over-HTTPS")
        self.assertEqual(result["records"][0]["data"], "192.0.2.10")
        labels = [r["propagasi_status"] for r in global_result["results"]]
        self.assertEqual(
            labels,
            ["Tidak ada record", "Sesuai", "Sesuai", "Berbeda", "Gagal"],
        )

    @patch(LOOKUP_RESOLVER)
    def test_all_noerror_empty_is_zero_percent_not_propagated(self, mock_lookup):
        mock_lookup.side_effect = lambda resolver, *a, **k: resolver_result(
            resolver["name"], [])

        result = lookup_dns("example.com", "A")

        self.assertEqual(result["global"]["propagated"], 0)
        self.assertEqual(result["global"]["percentage"], 0)
        self.assertEqual(result["global"]["no_record"], 5)
        self.assertEqual(result["global"]["failed"], 0)
        self.assertEqual(result["records"], [])

    @patch(LOOKUP_RESOLVER)
    def test_nxdomain_is_no_record_not_failed(self, mock_lookup):
        mock_lookup.side_effect = lambda resolver, *a, **k: resolver_result(
            resolver["name"], [], success=False,
            status="NXDOMAIN - nama domain tidak ditemukan.", status_code=3)

        result = lookup_dns("missing.example", "A")

        self.assertEqual(result["global"]["propagated"], 0)
        self.assertEqual(result["global"]["no_record"], 5)
        self.assertEqual(result["global"]["failed"], 0)

    @patch(LOOKUP_RESOLVER)
    def test_servfail_counts_as_failed_not_not_propagated(self, mock_lookup):
        def answer(resolver, *a, **k):
            if resolver["name"] == "AdGuard":
                return resolver_result(
                    resolver["name"], [], success=False,
                    status="SERVFAIL - server DNS gagal memproses query.",
                    status_code=2)
            return resolver_result(
                resolver["name"], [dns_record("A", "192.0.2.10")])

        mock_lookup.side_effect = answer
        result = lookup_dns("example.com", "A")

        self.assertEqual(result["global"]["propagated"], 4)
        self.assertEqual(result["global"]["percentage"], 80)
        self.assertEqual(result["global"]["failed"], 1)
        self.assertEqual(result["global"]["different"], 0)
        self.assertEqual(result["global"]["no_record"], 0)

    @patch(LOOKUP_RESOLVER)
    def test_cname_chain_does_not_make_equal_a_answers_different(self, mock_lookup):
        def answer(resolver, *a, **k):
            records = [dns_record("A", "192.0.2.10")]
            if resolver["name"] in ("Cloudflare DNS-over-HTTPS", "Quad9"):
                records = [
                    dns_record("CNAME", "target.example.net."),
                    dns_record("A", "192.0.2.10"),
                ]
            return resolver_result(resolver["name"], records)

        mock_lookup.side_effect = answer
        result = lookup_dns("www.example.com", "A")

        self.assertEqual(result["global"]["propagated"], 5)
        self.assertEqual(result["global"]["percentage"], 100)

    @patch(LOOKUP_RESOLVER)
    def test_route_shows_failed_separately_from_different(self, mock_lookup):
        mock_lookup.side_effect = by_resolver({
            "Cloudflare DNS-over-HTTPS": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.10")]),
            "Google DNS-over-HTTPS": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.10")]),
            "Quad9": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.10")]),
            "OpenDNS": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.99")]),
            "AdGuard": lambda n: resolver_result(
                n, [], success=False,
                status="Query gagal: timed out", status_code=None),
        })

        response = self.client.post(
            "/dns/dns-lookup",
            data={"target": "example.com", "record_type": "A"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("Propagasi Global: 3/5 (60%)", response.text)
        self.assertIn("Berbeda: 1 resolver", response.text)
        self.assertIn("gagal dihubungi: 1 resolver", response.text)
        self.assertIn("AdGuard", response.text)
        self.assertNotIn("AliDNS", response.text)


class DnsPropagationAuditTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    @patch(PROPAGATION_RESOLVER)
    def test_www_is_queried_as_is_not_stripped(self, mock_query):
        queried = []

        def answer(resolver, domain, record_type, **kwargs):
            queried.append(domain)
            return resolver_result(
                resolver["name"], [dns_record("A", "192.0.2.10")])

        mock_query.side_effect = answer
        result = cek_propagasi_dns("https://www.example.com/path", "A")

        self.assertEqual(result["domain"], "www.example.com")
        self.assertEqual(set(queried), {"www.example.com"})

    @patch(PROPAGATION_RESOLVER)
    def test_failed_separated_from_different(self, mock_query):
        mock_query.side_effect = by_resolver({
            "Cloudflare DNS-over-HTTPS": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.10")]),
            "Google DNS-over-HTTPS": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.10")]),
            "Quad9": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.10")]),
            "OpenDNS": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.99")]),
            "AdGuard": lambda n: resolver_result(
                n, [], success=False,
                status="SERVFAIL - server DNS gagal memproses query.",
                status_code=2),
        })

        result = cek_propagasi_dns("example.com", "A")

        self.assertEqual(result["tersebar"], 3)
        self.assertEqual(result["berbeda"], 1)
        self.assertEqual(result["gagal"], 1)
        self.assertEqual(result["tanpa_record"], 0)
        self.assertIn("jawaban berbeda", result["kesimpulan"])
        self.assertIn(
            "gagal dihubungi (belum dapat dinilai, bukan belum tersebar)",
            result["kesimpulan"],
        )
        statuses = {r["resolver"]: r["status"] for r in result["resolvers"]}
        self.assertEqual(statuses["OpenDNS"], "Berbeda")
        self.assertEqual(statuses["AdGuard"], "Gagal")

    @patch(PROPAGATION_RESOLVER)
    def test_empty_and_nxdomain_are_not_propagated_not_failed(self, mock_query):
        mock_query.side_effect = by_resolver({
            "Cloudflare DNS-over-HTTPS": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.10")]),
            "Google DNS-over-HTTPS": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.10")]),
            "Quad9": lambda n: resolver_result(
                n, [dns_record("A", "192.0.2.10")]),
            "OpenDNS": lambda n: resolver_result(n, []),
            "AdGuard": lambda n: resolver_result(
                n, [], success=False,
                status="NXDOMAIN - nama domain tidak ditemukan.",
                status_code=3),
        })

        result = cek_propagasi_dns("example.com", "A")

        self.assertEqual(result["tersebar"], 3)
        self.assertEqual(result["tanpa_record"], 2)
        self.assertEqual(result["gagal"], 0)
        self.assertIn("menjawab tanpa record A", result["kesimpulan"])
        statuses = {r["resolver"]: r["status"] for r in result["resolvers"]}
        self.assertEqual(statuses["OpenDNS"], "Tidak ada record")
        self.assertEqual(statuses["AdGuard"], "Tidak ditemukan (NXDOMAIN)")

    @patch(PROPAGATION_RESOLVER)
    def test_all_failed_is_not_reported_as_not_propagated(self, mock_query):
        mock_query.side_effect = lambda resolver, *a, **k: resolver_result(
            resolver["name"], [], success=False,
            status="Query gagal: timed out", status_code=None)

        result = cek_propagasi_dns("example.com", "A")

        self.assertEqual(result["tersebar"], 0)
        self.assertEqual(result["gagal"], 5)
        self.assertEqual(result["warna"], "red")
        self.assertIn("5 resolver gagal dihubungi", result["kesimpulan"])

    def test_page_copy_names_adguard_and_keeps_www(self):
        response = self.client.get("/dns/dns-propagation")

        self.assertEqual(response.status_code, 200)
        self.assertIn("AdGuard", response.text)
        self.assertNotIn("AliDNS", response.text)
        self.assertIn("awalan www dipertahankan", response.text)


def doh_result(records, status="NOERROR - query DNS berhasil.",
               status_code=0, success=True):
    return {
        "resolver": "Cloudflare DNS-over-HTTPS",
        "status": status,
        "status_code": status_code,
        "success": success,
        "records": records,
    }


class SubdomainFinderAuditTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    @patch(SUBDOMAIN_LOOKUP)
    def test_aaaa_only_and_cname_only_subdomains_are_found(self, mock_lookup):
        def answer(name, record_type, deadline=None):
            if name == "api.example.com" and record_type == "AAAA":
                return doh_result([{"type": "AAAA", "data": "2001:db8::1"}])
            if name == "blog.example.com" and record_type == "CNAME":
                return doh_result(
                    [{"type": "CNAME", "data": "target.example.net."}])
            return doh_result([])

        mock_lookup.side_effect = answer
        result = find_subdomains("example.com")

        found = {item["subdomain"]: item for item in result["found"]}
        self.assertEqual(set(found), {"api.example.com", "blog.example.com"})
        self.assertEqual(found["api.example.com"]["addresses"], ["2001:db8::1"])
        self.assertEqual(
            found["blog.example.com"]["cnames"], ["target.example.net"])
        self.assertEqual(found["blog.example.com"]["addresses"], [])
        self.assertFalse(result["wildcard"]["detected"])
        self.assertEqual(result["absent"], 28)
        self.assertEqual(result["error_count"], 0)

    @patch(SUBDOMAIN_LOOKUP)
    def test_wildcard_matches_are_not_counted_as_found(self, mock_lookup):
        def answer(name, record_type, deadline=None):
            if record_type != "A":
                return doh_result([])
            if name == "www.example.com":
                return doh_result([{"type": "A", "data": "192.0.2.10"}])
            # Nama acak probe dan semua nama lain dijawab wildcard.
            return doh_result([{"type": "A", "data": "192.0.2.99"}])

        mock_lookup.side_effect = answer
        result = find_subdomains("example.com")

        self.assertTrue(result["wildcard"]["detected"])
        self.assertIn("wildcard-probe-", result["wildcard"]["probe"])
        self.assertEqual(
            [item["subdomain"] for item in result["found"]],
            ["www.example.com"],
        )
        self.assertEqual(len(result["wildcard_matches"]), 29)
        self.assertTrue(
            all(item["status"] == "Wildcard"
                for item in result["wildcard_matches"]))

    @patch(SUBDOMAIN_LOOKUP)
    def test_wildcard_probe_failure_is_unknown_not_absent(self, mock_lookup):
        def answer(name, record_type, deadline=None):
            if name.startswith("wildcard-probe-"):
                return doh_result(
                    [], status="SERVFAIL - server DNS gagal memproses query.",
                    status_code=2, success=False)
            return doh_result([])

        mock_lookup.side_effect = answer
        result = find_subdomains("example.com")

        self.assertFalse(result["wildcard"]["detected"])
        self.assertTrue(result["wildcard"]["unknown"])
        self.assertEqual(result["found"], [])
        self.assertEqual(result["absent"], 30)

    @patch(SUBDOMAIN_LOOKUP)
    def test_error_and_timeout_separated_from_absent(self, mock_lookup):
        def answer(name, record_type, deadline=None):
            if name == "www.example.com" and record_type == "A":
                return doh_result([{"type": "A", "data": "192.0.2.10"}])
            if name == "mail.example.com" and record_type == "A":
                return doh_result(
                    [], status="SERVFAIL - server DNS gagal memproses query.",
                    status_code=2, success=False)
            if name == "api.example.com":
                return doh_result(
                    [], status="Query gagal: timed out",
                    status_code=None, success=False)
            return doh_result([])

        mock_lookup.side_effect = answer
        result = find_subdomains("example.com")

        self.assertEqual(
            [item["subdomain"] for item in result["found"]],
            ["www.example.com"],
        )
        error_names = {item["subdomain"] for item in result["errors"]}
        self.assertEqual(error_names, {"mail.example.com", "api.example.com"})
        self.assertTrue(
            all(item["status"] == "Tidak dapat dipastikan"
                for item in result["errors"]))
        self.assertEqual(result["absent"], 27)
        self.assertEqual(
            len(result["found"]) + result["absent"] + result["error_count"],
            30,
        )

    @patch(SUBDOMAIN_LOOKUP)
    def test_expired_deadline_is_error_not_absent(self, mock_lookup):
        deadline = Deadline.at(time.monotonic() - 1)

        result = _lookup_name("www.example.com", deadline=deadline)

        self.assertEqual(result["state"], "error")
        self.assertIn("timeout", result["errors"][0])
        mock_lookup.assert_not_called()

    @patch(
        "tools.DNS.subdomain_finder.router.find_subdomains",
        return_value={
            "domain": "example.com",
            "checked": 30,
            "total": 30,
            "found": [{
                "subdomain": "www.example.com",
                "addresses": ["192.0.2.10"],
                "cnames": [],
                "records": [{"type": "A", "data": "192.0.2.10"}],
                "errors": [],
                "status": "Hidup",
            }],
            "wildcard": {
                "detected": True,
                "unknown": False,
                "probe": "wildcard-probe-abc123.example.com",
                "records": [{"type": "A", "data": "192.0.2.99"}],
                "errors": [],
            },
            "wildcard_matches": [{}] * 29,
            "errors": [{
                "subdomain": "mail.example.com",
                "detail": "A: SERVFAIL",
                "status": "Tidak dapat dipastikan",
            }],
            "error_count": 1,
            "absent": 0,
            "record_types": ["A", "AAAA", "CNAME"],
        },
    )
    def test_route_shows_wildcard_and_error_sections(self, mock_find):
        response = self.client.post(
            "/dns/subdomain-finder", data={"target": "example.com"})

        self.assertEqual(response.status_code, 200)
        self.assertIn("Wildcard DNS terdeteksi", response.text)
        self.assertIn("Tidak dapat dipastikan (error/timeout)", response.text)
        self.assertIn("mail.example.com", response.text)
        self.assertIn("A, AAAA, dan CNAME", response.text)


class ReverseDnsAuditTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    @patch(REVERSE_LOOKUP)
    def test_servfail_refused_timeout_distinguished_from_not_found(
            self, mock_lookup):
        cases = [
            ("SERVFAIL - server DNS gagal memproses query.", 2),
            ("REFUSED - query ditolak server DNS.", 5),
            ("Query gagal: timed out", None),
        ]
        for status, code in cases:
            with self.subTest(status=status):
                mock_lookup.return_value = doh_result(
                    [], status=status, status_code=code, success=False)
                with self.assertRaises(ValueError) as ctx:
                    reverse_lookup("185.199.108.153")
                message = str(ctx.exception)
                self.assertIn("tidak dapat dipastikan", message)
                self.assertIn("bukan berarti PTR record tidak ada", message)

    @patch(REVERSE_LOOKUP)
    def test_nxdomain_and_empty_noerror_are_not_found(self, mock_lookup):
        for status, code, success in [
            ("NXDOMAIN - nama domain tidak ditemukan.", 3, False),
            ("NOERROR - query DNS berhasil.", 0, True),
        ]:
            with self.subTest(status=status):
                mock_lookup.return_value = doh_result(
                    [], status=status, status_code=code, success=success)
                result = reverse_lookup("185.199.108.153")
                self.assertEqual(result["status"], "Tidak Ditemukan")
                self.assertIsNone(result["hostname"])

    @patch(REVERSE_LOOKUP)
    def test_non_global_ip_is_not_sent_to_public_ptr(self, mock_lookup):
        for ip in [
            "192.168.1.1", "10.0.0.5", "172.16.0.9", "100.64.1.1",
            "127.0.0.1", "169.254.1.1", "192.0.2.1", "198.18.0.1",
            "::1", "fe80::1", "fd00::1", "2001:db8::1",
        ]:
            with self.subTest(ip=ip):
                result = reverse_lookup(ip)
                self.assertEqual(
                    result["status"], "Tidak Dicek (IP Non-Publik)")
                self.assertIsNone(result["hostname"])
                self.assertIn("tidak dikirim", result["detail"])
        mock_lookup.assert_not_called()

    @patch(REVERSE_LOOKUP)
    def test_route_non_global_ip_shows_explanation_without_query(
            self, mock_lookup):
        response = self.client.post(
            "/dns/reverse-dns", data={"target": "192.168.1.1"})

        self.assertEqual(response.status_code, 200)
        self.assertIn("Tidak Dicek (IP Non-Publik)", response.text)
        self.assertIn("bukan IP publik global", response.text)
        mock_lookup.assert_not_called()


class DnsLeakJsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = DNS_LEAK_HTML.read_text(encoding="utf-8")

    def test_conclusion_parser_logic_with_node(self):
        if shutil.which("node") is None:
            self.skipTest("node tidak tersedia")
        match = re.search(
            r"function parseConclusion\(conclusion\) \{.*?\n    \}",
            self.html,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match, "parseConclusion tidak ditemukan")
        cases = {
            "No DNS leak found.": "safe",
            "No DNS leak detected": "safe",
            "DNS leak test completed: no leak": "safe",
            "Your DNS is not leaking": "safe",
            "You may be leaking DNS requests": "leaking",
            "DNS leak detected": "leaking",
            "Possible DNS leak found": "leaking",
            "": "unknown",
            "Test completed": "unknown",
            "Something else entirely": "unknown",
        }
        script = (
            match.group(0)
            + "\nvar cases = JSON.parse(process.argv[1]);"
            + "\nvar out = {};"
            + "\nObject.keys(cases).forEach(function (k) {"
            + " out[k] = parseConclusion(k); });"
            + "\nconsole.log(JSON.stringify(out));"
        )
        completed = subprocess.run(
            ["node", "-e", script, json.dumps(cases)],
            capture_output=True, text=True, timeout=30, check=True,
        )
        self.assertEqual(json.loads(completed.stdout), cases)

    def test_negative_conclusion_checked_before_leaking(self):
        self.assertNotIn("/may be leaking|dns leak/i", self.html)
        negative = self.html.index("no dns leak")
        leaking = self.html.index("may be leaking")
        self.assertLess(negative, leaking)

    def test_empty_or_unknown_conclusion_is_cannot_determine(self):
        self.assertIn('conclusionKind === "safe"', self.html)
        self.assertIn(
            "kesimpulan Bash.ws kosong atau tidak dikenali", self.html)
        self.assertIn("belum bisa dinilai aman atau bocor", self.html)

    def test_fetches_have_abort_controller_timeouts(self):
        self.assertIn("async function fetchWithTimeout", self.html)
        self.assertIn("new AbortController()", self.html)
        self.assertIn("signal: controller.signal", self.html)
        self.assertIn('fetchWithTimeout("/dns/dns-leak/id"', self.html)
        self.assertIn("8000", self.html)
        self.assertIn('"/dnsleak/test/" + runId + "?json"', self.html)
        self.assertIn("10000", self.html)
        self.assertIn("AbortError", self.html)

    def test_polling_waits_for_stable_resolver_list(self):
        self.assertIn("pollingStabil >= 2", self.html)
        self.assertIn("attempt < 8", self.html)
        self.assertIn("jumlahResolverTerakhir", self.html)
        # Pola lama yang berhenti di resolver pertama sudah hilang.
        self.assertNotIn(
            'if (payload.some(function (item) { return item.type === "dns"; })) break;',
            self.html,
        )

    def test_display_and_banner_copy_unchanged(self):
        self.assertIn("<h1>DNS Leak Test</h1>", self.html)
        self.assertIn(
            "Bash.ws menerima IP publik dan metadata resolver selama tes.",
            self.html,
        )
        self.assertIn("Mulai Tes Kebocoran", self.html)


if __name__ == "__main__":
    unittest.main()
