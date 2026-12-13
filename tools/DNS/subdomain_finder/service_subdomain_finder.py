import concurrent.futures
import ipaddress
import re

from external_limits import Deadline
from tools.DNS.dns_lookup.service_dns import lookup_via_direct_doh


COMMON_SUBDOMAINS = (
    "www",
    "mail",
    "admin",
    "api",
    "blog",
    "shop",
    "dev",
    "ftp",
    "test",
    "portal",
    "app",
    "docs",
    "support",
    "staging",
    "status",
    "cdn",
    "static",
    "media",
    "news",
    "forum",
    "store",
    "webmail",
    "vpn",
    "cloud",
    "mobile",
    "beta",
    "auth",
    "login",
    "smtp",
    "api-v1",
)
MAX_WORKERS = 5
SUBDOMAIN_DEADLINE_SECONDS = 20


def _normalize_domain(target):
    try:
        domain = target.strip().rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise ValueError("Nama domain tidak valid.") from error

    labels = domain.split(".")
    if (
        len(labels) < 2
        or len(domain) > 253
        or any(
            not label
            or len(label) > 63
            or not re.fullmatch(r"[a-z0-9-]+", label)
            or label.startswith("-")
            or label.endswith("-")
            for label in labels
        )
    ):
        raise ValueError("Masukkan nama domain yang valid, misalnya example.com.")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    raise ValueError("Masukkan nama domain, bukan alamat IP.")


def _lookup_a_record(name, deadline=None):
    if deadline is not None and deadline.remaining() <= 0:
        return []
    result = lookup_via_direct_doh(name, "A", deadline=deadline)
    addresses = []
    for record in result["records"]:
        if record.get("type") != "A":
            continue
        address = str(record.get("data", "")).strip()
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            continue
        # Abaikan fake-IP OpenClash bila suatu saat muncul dari resolver.
        if parsed in ipaddress.ip_network("198.18.0.0/15"):
            continue
        addresses.append(address)
    return addresses


def find_subdomains(target):
    domain = _normalize_domain(target)
    names = [f"{label}.{domain}" for label in COMMON_SUBDOMAINS]

    deadline = Deadline(SUBDOMAIN_DEADLINE_SECONDS)
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        answers = list(executor.map(
            lambda name: _lookup_a_record(name, deadline=deadline),
            names,
        ))

    found = [
        {
            "subdomain": name,
            "addresses": addresses,
            "status": "Hidup",
        }
        for name, addresses in zip(names, answers)
        if addresses
    ]
    return {
        "domain": domain,
        "checked": len(COMMON_SUBDOMAINS),
        "total": len(COMMON_SUBDOMAINS),
        "found": found,
    }
