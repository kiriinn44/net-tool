import ipaddress

from tools.DNS.dns_lookup.service_dns import lookup_via_direct_doh


def reverse_lookup(target):
    try:
        address = ipaddress.ip_address(target.strip())
    except ValueError as error:
        raise ValueError("Masukkan alamat IPv4 atau IPv6 yang valid.") from error

    result = lookup_via_direct_doh(address.reverse_pointer, "PTR")
    if result["status"].startswith("Query gagal:"):
        raise ValueError(
            "Resolver DNS tidak dapat menyelesaikan pencarian PTR: "
            + result["status"][len("Query gagal: "):]
        )

    hostnames = [
        str(record["data"]).rstrip(".")
        for record in result["records"]
        if record.get("type") == "PTR" and record.get("data")
    ]
    if not hostnames:
        return {
            "ip": str(address),
            "hostname": None,
            "status": "Tidak Ditemukan",
        }
    return {
        "ip": str(address),
        "hostname": ", ".join(hostnames),
        "status": "Ditemukan",
    }
