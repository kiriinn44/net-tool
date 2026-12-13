# KTP service.py | Deteksi My Public IP | tools/IP/my_ip/service.py
# File apa: Mengambil dan mengklasifikasikan alamat koneksi pengguna.
# Fungsi: Memakai helper identitas bersama; header proxy hanya dipercaya
#         bila deployment mengaktifkan trust proxy headers/Render.
# Route: Dipanggil router.py pada GET /ip/my-ip.
# Konsep: Tidak melakukan request keluar; klasifikasi memakai ipaddress.
# Kalau error: Mengembalikan None jika header tepercaya dan remote address
#              tidak valid.
# Kapan edit: Ubah aturan pemilihan alamat atau klasifikasinya.
# File berhubungan: router.py, my_ip.html, meta.py, client_ip.py.
from client_ip import resolve_client_ip


def deteksi_ip_pengguna(headers, remote_addr, trusted=None):
    """Deteksi IP dari headers request dan remote address.

    `headers` adalah mapping header request. Untuk kompatibilitas pemanggil
    lama, string diperlakukan sebagai nilai X-Forwarded-For.
    """
    if isinstance(headers, str) or headers is None:
        headers = {"x-forwarded-for": headers or ""}
    return resolve_client_ip(headers, remote_addr, trusted=trusted)


def klasifikasi_ip(ip):
    if ip.is_global:
        jenis = "Public"
    elif ip.is_private:
        jenis = "Private"
    else:
        jenis = "Khusus / non-global"

    return {
        "ip": str(ip),
        "versi": f"IPv{ip.version}",
        "jenis": jenis,
    }


def info_ip_pengguna(headers, remote_addr, trusted=None):
    ip, sumber = deteksi_ip_pengguna(headers, remote_addr, trusted=trusted)
    if ip is None:
        return None

    hasil = klasifikasi_ip(ip)
    hasil["sumber"] = sumber
    return hasil
