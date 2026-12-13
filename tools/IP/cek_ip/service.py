# KTP service.py | Rumus Cek IP | tools/IP/cek_ip/service.py
# File apa: Analisis alamat IP IPv4/IPv6.
# Fungsi: Menentukan kategori Public/Private/Khusus, kelas IPv4, serta
#         ISP, layanan, kota, region, negara, dan ASN untuk IP global.
# Route: Dipanggil router.py pada POST /ip/cek-ip.
# Konsep: Klasifikasi memakai ipaddress bawaan Python; detail IP global
#         memakai lookup yang sama dengan My Public IP.
# Kalau error: ValueError diteruskan ke router.py untuk ditampilkan.
# Kapan edit: Ubah klasifikasi alamat IP di sini.
# File berhubungan: router.py, cek_ip.html, meta.py.
import ipaddress

from tools.IP.my_ip.service import detail_ip_dari_provider

PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def kelas_ipv4(ip):
    if ip.version == 6:
        return "Tidak berlaku (IPv6)"

    oktet_pertama = int(ip) >> 24
    if oktet_pertama <= 127:
        return "A"
    if oktet_pertama <= 191:
        return "B"
    if oktet_pertama <= 223:
        return "C"
    if oktet_pertama <= 239:
        return "D"
    return "E"


def cek_ip(teks: str, detail_lookup=None):
    try:
        ip = ipaddress.ip_address(teks.strip())
    except ValueError as e:
        raise ValueError("IP tidak valid. Masukkan alamat IPv4 atau IPv6.") from e

    is_private = any(ip in network for network in PRIVATE_NETWORKS)
    if is_private:
        jenis = "Private"
    elif ip.is_global:
        jenis = "Public"
    else:
        jenis = "Khusus / non-global"

    hasil = {
        "ip": str(ip),
        "versi": f"IPv{ip.version}",
        "jenis": jenis,
        "kelas": kelas_ipv4(ip),
        "global": "Ya" if ip.is_global else "Tidak",
        "loopback": "Ya" if ip.is_loopback else "Tidak",
        "link_local": "Ya" if ip.is_link_local else "Tidak",
        "multicast": "Ya" if ip.is_multicast else "Tidak",
    }

    if ip.is_global:
        detail = (detail_lookup or detail_ip_dari_provider)(ip)
        hasil.update(detail)
        hasil["negara"] = hasil.pop("negara_provider", "Tidak diketahui")
    else:
        tidak_berlaku = "Tidak berlaku (IP non-global)"
        hasil.update(
            {
                "isp": tidak_berlaku,
                "layanan": tidak_berlaku,
                "kota": tidak_berlaku,
                "region": tidak_berlaku,
                "negara": tidak_berlaku,
                "asn": tidak_berlaku,
            }
        )

    return hasil
