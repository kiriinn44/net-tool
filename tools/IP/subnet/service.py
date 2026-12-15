# KTP service.py | Rumus Subnet Calculator | tools/IP/subnet/service.py
# File apa: Menghitung network, alamat, host, range, dan binary subnet.
# Fungsi: Memproses CIDR IPv4/IPv6 dengan ipaddress bawaan Python.
# Route: Dipanggil router.py pada POST /subnet.
# Konsep: Perhitungan terpisah dari route dan HTML; input CIDR diproses di sini.
# Kalau error: ValueError diteruskan ke router.py untuk ditampilkan ke halaman.
# Kapan edit: Ubah rumus subnet di sini, bukan form atau route.
# File berhubungan: router.py, subnet.html, meta.py.
import ipaddress

from tools.IP.classification import klasifikasi_network


def hitung_subnet(cidr: str):
    net = ipaddress.ip_network(cidr, strict=False)
    pertama = net.network_address
    terakhir = net[-1]
    catatan = ""
    if net.version == 6:
        # IPv6 tidak memakai broadcast dan tidak ada alamat network/
        # broadcast yang dikorbankan: semua alamat dalam prefix usable,
        # termasuk /127 (point-to-point, RFC 6164) dan /128 (host route).
        broadcast = "Tidak ada (IPv6 tidak memakai broadcast)"
        jumlah_host = net.num_addresses
        rentang_host = f"{pertama} - {terakhir}"
        if net.prefixlen == 127:
            catatan = "/127 adalah link point-to-point: kedua alamat usable."
        elif net.prefixlen == 128:
            catatan = "/128 adalah host route: satu alamat."
    elif net.prefixlen == 32:
        broadcast = str(terakhir)
        jumlah_host = 1
        rentang_host = f"{pertama} - {terakhir}"
        catatan = "/32 adalah host route: satu alamat."
    elif net.prefixlen == 31:
        # RFC 3021: /31 point-to-point, tidak ada network/broadcast
        # terpisah; kedua alamat usable.
        broadcast = "Tidak ada (/31 point-to-point, RFC 3021)"
        jumlah_host = 2
        rentang_host = f"{pertama} - {terakhir}"
        catatan = "/31 adalah link point-to-point: kedua alamat usable."
    else:
        broadcast = str(net.broadcast_address)
        jumlah_host = net.num_addresses - 2
        rentang_host = f"{pertama + 1} - {net.broadcast_address - 1}"
    if net.version == 4:
        binary = ".".join(f"{int(x):08b}" for x in str(net.network_address).split("."))
    else:
        binary = ":".join(
            f"{int(group, 16):016b}"
            for group in net.network_address.exploded.split(":")
        )
    jenis = klasifikasi_network(net)
    return {
        "input": cidr,
        "network": str(net.network_address),
        "broadcast": broadcast,
        "netmask": str(net.netmask),
        "prefix": net.prefixlen,
        "versi": f"IPv{net.version}",
        "jumlah_alamat": net.num_addresses,
        "jumlah_host": jumlah_host,
        "range": rentang_host,
        "binary": binary,
        "jenis": jenis,
        # Kunci lama dipertahankan untuk kompatibilitas template/pemanggil.
        "is_private": jenis,
        "catatan": catatan,
    }
