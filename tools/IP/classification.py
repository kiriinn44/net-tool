# KTP classification.py | Klasifikasi IP bersama | tools/IP/classification.py
# File apa: Satu sumber label kategori alamat/network untuk tool IP.
# Fungsi: Membedakan Public, Private, CGNAT, multicast, loopback,
#         link-local, dokumentasi, dan fake-IP/benchmarking.
# Route: Tidak punya route; dipakai service tool IP.
# Konsep: Range khusus dicek eksplisit karena ipaddress.is_private/is_global
#         tidak cukup (mis. dokumentasi dianggap private dan multicast
#         dianggap global oleh Python).
# Kalau error: Input bukan IP/network akan memunculkan ValueError/TypeError.
# Kapan edit: Ubah label atau range kategori IP di sini agar semua tool sinkron.
# File berhubungan: cek_ip, my_ip, konverter_ip, subnet, cek_cidr,
#                   cidr_range, dan vlsm_planner service.py.
import ipaddress


def _networks(*cidrs):
    return tuple(ipaddress.ip_network(cidr) for cidr in cidrs)


# Urutan penting: kategori paling spesifik dicek sebelum Private/Public.
_KATEGORI = (
    ("Unspecified", _networks("0.0.0.0/32", "::/128")),
    ("Loopback", _networks("127.0.0.0/8", "::1/128")),
    ("Multicast", _networks("224.0.0.0/4", "ff00::/8")),
    ("Link-local", _networks("169.254.0.0/16", "fe80::/10")),
    ("CGNAT / Shared Address Space", _networks("100.64.0.0/10")),
    (
        "Dokumentasi (documentation)",
        _networks(
            "192.0.2.0/24",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "2001:db8::/32",
        ),
    ),
    (
        "Fake-IP / Benchmarking (198.18.0.0/15)",
        _networks("198.18.0.0/15"),
    ),
    (
        "Private",
        _networks("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"),
    ),
)

PRIVATE_NETWORKS = _KATEGORI[-1][1]


def _sebagai_ip(ip):
    if isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return ip
    return ipaddress.ip_address(str(ip).strip())


def _sebagai_network(network):
    if isinstance(network, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return network
    return ipaddress.ip_network(str(network).strip(), strict=False)


def klasifikasi_ip(ip) -> str:
    """Label kategori satu alamat IP, konsisten untuk semua tool IP."""
    alamat = _sebagai_ip(ip)
    for label, networks in _KATEGORI:
        if any(
            alamat.version == network.version and alamat in network
            for network in networks
        ):
            return label
    if alamat.is_global:
        return "Public"
    return "Khusus / non-global"


def is_public_global(ip) -> bool:
    """True hanya untuk unicast global yang layak lookup provider."""
    return klasifikasi_ip(ip) == "Public"


def klasifikasi_network(network) -> str:
    """Label kategori network; network yang melintasi kategori = Campuran."""
    net = _sebagai_network(network)
    label_tumpang_tindih = []
    for label, networks in _KATEGORI:
        for khusus in networks:
            if net.version != khusus.version:
                continue
            if net.subnet_of(khusus):
                return label
            if net.overlaps(khusus):
                label_tumpang_tindih.append(label)
    if label_tumpang_tindih:
        unik = ", ".join(dict.fromkeys(label_tumpang_tindih))
        return f"Campuran (sebagian {unik})"
    if net.is_global:
        return "Public"
    return "Khusus / non-global"
