# KTP service.py | Pemeriksa IP / CIDR | tools/IP/cek_cidr/service.py
# File apa: Memeriksa keanggotaan IP dan overlap antar network IPv4/IPv6.
# Fungsi: Menghasilkan status Termasuk/Tidak Termasuk dan Overlap/Tidak Overlap.
# Route: Dipanggil router.py pada POST /ip/cek-cidr.
# Konsep: Menggunakan ipaddress bawaan Python; beda versi IP tidak cocok/overlap.
# Kalau error: ValueError menyebut input IP atau baris CIDR yang salah.
# Kapan edit: Ubah validasi dan perhitungan membership/overlap di sini.
# File berhubungan: router.py, cek_cidr.html, meta.py.
import ipaddress

from tools.IP.classification import klasifikasi_ip, klasifikasi_network

# Batas baris agar pasangan overlap (n*(n-1)/2) tidak meledak: 50 baris
# berarti maksimal 1.225 pasangan yang dihitung dan ditampilkan.
MAX_CIDR_ROWS = 50


def cek_ip_dan_overlap(alamat_ip: str, daftar_cidr: str):
    try:
        ip = ipaddress.ip_address(alamat_ip.strip())
    except ValueError as e:
        raise ValueError("Alamat IP tidak valid. Masukkan IPv4 atau IPv6.") from e

    networks = []
    for nomor_baris, baris in enumerate(daftar_cidr.splitlines(), start=1):
        cidr = baris.strip()
        if not cidr:
            continue
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError as e:
            raise ValueError(f"CIDR pada baris {nomor_baris} tidak valid: {e}") from e
        networks.append(network)
        if len(networks) > MAX_CIDR_ROWS:
            raise ValueError(
                f"Daftar CIDR maksimal {MAX_CIDR_ROWS} baris "
                f"(pasangan overlap dibatasi agar hasil tetap terbaca); "
                f"baris {nomor_baris} melebihi batas itu."
            )

    if not networks:
        raise ValueError("Masukkan minimal satu CIDR, satu CIDR per baris.")

    keanggotaan = [
        {
            "cidr": str(network),
            "status": (
                "Termasuk"
                if ip.version == network.version and ip in network
                else "Tidak Termasuk"
            ),
            "jenis": klasifikasi_network(network),
        }
        for network in networks
    ]

    overlap = []
    for index, network in enumerate(networks):
        for other in networks[index + 1:]:
            is_overlap = (
                network.version == other.version
                and network.overlaps(other)
            )
            overlap.append({
                "cidr_1": str(network),
                "cidr_2": str(other),
                "status": "Overlap" if is_overlap else "Tidak Overlap",
            })

    return {
        "ip": str(ip),
        "versi": f"IPv{ip.version}",
        "jenis": klasifikasi_ip(ip),
        "keanggotaan": keanggotaan,
        "overlap": overlap,
    }
