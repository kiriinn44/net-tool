# KTP service.py | Rumus Konverter IP | tools/IP/konverter_ip/service.py
# File apa: Mengubah alamat IP ke representasi binary dan hexadecimal.
# Fungsi: Memproses IPv4 per oktet dan IPv6 sebagai 128 bit penuh.
# Route: Dipanggil router.py pada POST /konverter-ip.
# Konsep: IPv6 ditampilkan dengan lebar tetap agar nol di depan tidak hilang.
# Kalau error: ValueError diteruskan ke router.py untuk ditampilkan.
# Kapan edit: Ubah format konversi alamat IP di sini.
# File berhubungan: router.py, konverter_ip.html, meta.py.
import ipaddress

from tools.IP.classification import klasifikasi_ip


def ipv6_ke_binary(ip: ipaddress.IPv6Address) -> str:
    return f"{int(ip):0128b}"


def ipv6_ke_hex(ip: ipaddress.IPv6Address) -> str:
    return f"{int(ip):032x}"


def konversi(ip: str):
    obj = ipaddress.ip_address(ip)
    if obj.version == 4:
        binary = ".".join(f"{int(x):08b}" for x in ip.split("."))
        hex_ip = ".".join(f"{int(x):02x}" for x in ip.split("."))
    else:
        binary = ipv6_ke_binary(obj)
        hex_ip = ipv6_ke_hex(obj)

    return {
        "ip": ip,
        "binary": binary,
        "hex": hex_ip,
        "versi": f"IPv{obj.version}",
        "jenis": klasifikasi_ip(obj),
        # Kunci lama dipertahankan untuk kompatibilitas pemanggil.
        "is_private": klasifikasi_ip(obj),
    }