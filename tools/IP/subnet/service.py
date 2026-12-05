# KTP service.py | Rumus Subnet Calculator | tools/IP/subnet/service.py
# File apa: Menghitung network, alamat, host, range, dan binary subnet.
# Fungsi: Memproses CIDR IPv4/IPv6 dengan ipaddress bawaan Python.
# Route: Dipanggil router.py pada POST /subnet.
# Konsep: Perhitungan terpisah dari route dan HTML; input CIDR diproses di sini.
# Kalau error: ValueError diteruskan ke router.py untuk ditampilkan ke halaman.
# Kapan edit: Ubah rumus subnet di sini, bukan form atau route.
# File berhubungan: router.py, subnet.html, meta.py.
import ipaddress

def hitung_subnet(cidr: str):
    net = ipaddress.ip_network(cidr, strict=False)
    jumlah_host = max(net.num_addresses - 2, 0)
    if net.prefixlen == net.max_prefixlen:
        rentang_host = "-"
    else:
        rentang_host = f"{net.network_address + 1} - {net.broadcast_address - 1}"
    if net.version == 4:
        binary = ".".join(f"{int(x):08b}" for x in str(net.network_address).split("."))
    else:
        binary = ":".join(
            f"{int(group, 16):016b}"
            for group in net.network_address.exploded.split(":")
        )
    return {
        "input": cidr,
        "network": str(net.network_address),
        "broadcast": str(net.broadcast_address),
        "netmask": str(net.netmask),
        "jumlah_host": jumlah_host,
        "range": rentang_host,
        "binary": binary,
        "is_private": "Private (Lokal)" if net.is_private else "Public (Internet)",
    }
