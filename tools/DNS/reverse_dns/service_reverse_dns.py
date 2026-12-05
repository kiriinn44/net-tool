import ipaddress

import dns.exception
import dns.resolver


def reverse_lookup(target):
    try:
        address = ipaddress.ip_address(target.strip())
    except ValueError as error:
        raise ValueError("Masukkan alamat IPv4 atau IPv6 yang valid.") from error

    resolver = dns.resolver.Resolver()
    resolver.timeout = 1.5
    resolver.lifetime = 3

    try:
        answer = resolver.resolve(address.reverse_pointer, "PTR", lifetime=3)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return {
            "ip": str(address),
            "hostname": None,
            "status": "Tidak Ditemukan",
        }

    hostnames = [record.to_text().rstrip(".") for record in answer]
    return {
        "ip": str(address),
        "hostname": ", ".join(hostnames),
        "status": "Ditemukan",
    }
