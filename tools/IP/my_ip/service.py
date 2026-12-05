# KTP service.py | Deteksi My Public IP | tools/IP/my_ip/service.py
# File apa: Mengambil dan mengklasifikasikan alamat koneksi pengguna.
# Fungsi: Membaca X-Forwarded-For atau remote address, lalu menentukan versi dan jenis IP.
# Route: Dipanggil router.py pada GET /ip/my-ip.
# Konsep: Tidak melakukan request keluar; klasifikasi memakai ipaddress.
# Kalau error: Mengembalikan None jika header dan remote address tidak valid.
# Kapan edit: Ubah aturan pemilihan alamat atau klasifikasinya.
# File berhubungan: router.py, my_ip.html, meta.py.
import ipaddress


def _parse_alamat(teks):
    if not teks:
        return None
    try:
        return ipaddress.ip_address(teks.strip())
    except ValueError:
        return None


def deteksi_ip_pengguna(x_forwarded_for, remote_addr):
    remote_ip = _parse_alamat(remote_addr)
    if remote_ip and remote_ip.is_global:
        return remote_ip, "Remote address"

    for alamat in (x_forwarded_for or "").split(","):
        forwarded_ip = _parse_alamat(alamat)
        if forwarded_ip:
            return forwarded_ip, "X-Forwarded-For"

    if remote_ip:
        return remote_ip, "Remote address"
    return None, None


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


def info_ip_pengguna(x_forwarded_for, remote_addr):
    ip, sumber = deteksi_ip_pengguna(x_forwarded_for, remote_addr)
    if ip is None:
        return None

    hasil = klasifikasi_ip(ip)
    hasil["sumber"] = sumber
    return hasil
