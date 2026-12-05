import concurrent.futures
import ipaddress
import re

import dns.resolver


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
QUERY_TIMEOUT = 1.5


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


def _lookup_a_record(name):
    resolver = dns.resolver.Resolver()
    resolver.timeout = QUERY_TIMEOUT
    resolver.lifetime = QUERY_TIMEOUT
    try:
        answers = resolver.resolve(name, "A", lifetime=QUERY_TIMEOUT)
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.resolver.LifetimeTimeout,
    ):
        return []
    return [answer.address for answer in answers]


def find_subdomains(target):
    domain = _normalize_domain(target)
    names = [f"{label}.{domain}" for label in COMMON_SUBDOMAINS]

    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        answers = list(executor.map(_lookup_a_record, names))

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
