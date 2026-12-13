"""Identitas IP klien bersama untuk rate limit dan My Public IP.

Header proxy hanya dipercaya bila deployment memang berada di belakang
proxy tepercaya. Di belakang Cloudflare, CF-Connecting-IP adalah sumber
utama. Untuk proxy lain, entri terakhir X-Forwarded-For adalah hop yang
ditambahkan proxy tepercaya; entri di depannya dapat dikirim sendiri oleh
pengunjung sehingga tidak boleh dipakai sebagai identitas.
"""

import ipaddress
import os


def trust_proxy_headers() -> bool:
    return (
        os.getenv("NET_TOOL_TRUST_PROXY_HEADERS", "").strip().lower()
        in {"1", "true", "yes"}
        or os.getenv("RENDER", "").strip().lower() == "true"
    )


def _parse_ip(value):
    if value is None:
        return None
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


def _header(headers, name):
    if headers is None:
        return None
    getter = getattr(headers, "get", None)
    if getter is None:
        return None
    value = getter(name)
    if value is None:
        value = getter(name.title())
    return value


def resolve_client_ip(headers, remote_addr, trusted=None):
    """Kembalikan (ipaddress|None, sumber) sesuai aturan trust deployment."""
    if trusted is None:
        trusted = trust_proxy_headers()

    if trusted:
        cf_ip = _parse_ip(_header(headers, "cf-connecting-ip"))
        if cf_ip is not None:
            return cf_ip, "CF-Connecting-IP"

        forwarded_for = _header(headers, "x-forwarded-for") or ""
        for candidate in reversed(str(forwarded_for).split(",")):
            forwarded_ip = _parse_ip(candidate)
            if forwarded_ip is not None:
                return forwarded_ip, "X-Forwarded-For"

    remote_ip = _parse_ip(remote_addr)
    if remote_ip is not None:
        return remote_ip, "Remote address"
    return None, None
