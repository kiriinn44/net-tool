# KTP service.py | Deteksi My Public IP | tools/IP/my_ip/service.py
# File apa: Mengambil dan mengklasifikasikan alamat koneksi pengguna.
# Fungsi: Memakai helper identitas bersama; header proxy hanya dipercaya
#         bila deployment mengaktifkan trust proxy headers/Render.
# Route: Dipanggil router.py pada GET /ip/my-ip.
# Konsep: Tidak melakukan request keluar; negara dibaca dari header
#         CF-IPCountry Cloudflare bila sumber IP memang CF-Connecting-IP.
# Kalau error: Mengembalikan None jika header tepercaya dan remote address
#              tidak valid.
# Kapan edit: Ubah aturan pemilihan alamat atau klasifikasinya.
# File berhubungan: router.py, my_ip.html, meta.py, client_ip.py.
from client_ip import resolve_client_ip

NAMA_NEGARA = {
    "AU": "Australia",
    "BR": "Brasil",
    "CA": "Kanada",
    "CN": "Tiongkok",
    "DE": "Jerman",
    "FR": "Prancis",
    "GB": "Britania Raya",
    "HK": "Hong Kong",
    "ID": "Indonesia",
    "IN": "India",
    "JP": "Jepang",
    "KR": "Korea Selatan",
    "MY": "Malaysia",
    "NL": "Belanda",
    "PH": "Filipina",
    "SG": "Singapura",
    "TH": "Thailand",
    "TW": "Taiwan",
    "US": "Amerika Serikat",
    "VN": "Vietnam",
}


def _header(headers, name):
    getter = getattr(headers, "get", None)
    if getter is None:
        return None
    value = getter(name)
    if value is None:
        value = getter(name.title())
    return value


def negara_dari_header(headers, sumber):
    """Ambil negara dari CF-IPCountry hanya untuk IP dari Cloudflare."""
    if sumber != "CF-Connecting-IP":
        return "Tidak diketahui"

    kode = str(_header(headers, "cf-ipcountry") or "").strip().upper()
    if kode == "T1":
        return "Tor"
    if len(kode) != 2 or not kode.isalpha() or kode == "XX":
        return "Tidak diketahui"

    bendera = "".join(chr(0x1F1E6 + ord(huruf) - ord("A")) for huruf in kode)
    nama = NAMA_NEGARA.get(kode)
    if nama:
        return f"{nama} ({kode}) {bendera}"
    return f"{kode} {bendera}"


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
    if isinstance(headers, str) or headers is None:
        headers = {"x-forwarded-for": headers or ""}
    ip, sumber = deteksi_ip_pengguna(headers, remote_addr, trusted=trusted)
    if ip is None:
        return None

    hasil = klasifikasi_ip(ip)
    hasil["negara"] = negara_dari_header(headers, sumber)
    hasil["sumber"] = sumber
    return hasil
