# KTP service.py | Deteksi My Public IP | tools/IP/my_ip/service.py
# File apa: Mengambil dan mengklasifikasikan alamat koneksi pengguna.
# Fungsi: Memakai helper identitas bersama; header proxy hanya dipercaya
#         bila deployment mengaktifkan trust proxy headers/Render.
# Route: Dipanggil router.py pada GET /ip/my-ip.
# Konsep: Negara dibaca dari header CF-IPCountry Cloudflare bila sumber IP
#         memang CF-Connecting-IP; detail ISP/lokasi dicari ke FreeIPAPI
#         dengan cache, ASN RIPEstat menjadi cadangan.
# Kalau error: Mengembalikan None jika header tepercaya dan remote address
#              tidak valid.
# Kapan edit: Ubah aturan pemilihan alamat atau klasifikasinya.
# File berhubungan: router.py, my_ip.html, meta.py, client_ip.py.
import json
import threading
import time
from urllib.parse import quote

import httpx

from client_ip import resolve_client_ip
from external_limits import Deadline, read_response_limited
from tools.IP.classification import is_public_global
from tools.IP.classification import klasifikasi_ip as _klasifikasi_bersama

RIPESTAT_NETWORK_INFO = (
    "https://stat.ripe.net/data/network-info/data.json?resource={ip}"
)
RIPESTAT_AS_OVERVIEW = (
    "https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}"
)
FREEIPAPI_URL = "https://free.freeipapi.com/api/v1/json/{ip}"
DETAIL_CACHE_SECONDS = 3600
DETAIL_DEADLINE_SECONDS = 4
MAX_DETAIL_RESPONSE_BYTES = 256 * 1024
_detail_cache = {}
_detail_cache_lock = threading.Lock()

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


def _ambil_json_detail(url, deadline):
    with httpx.Client(
        timeout=deadline.timeout(3), trust_env=False, proxy=None
    ) as client:
        with client.stream(
            "GET", url, headers={"Accept": "application/json"}
        ) as response:
            response.raise_for_status()
            deadline.check()
            content = read_response_limited(
                response, MAX_DETAIL_RESPONSE_BYTES
            )
    return json.loads(content.decode("utf-8", "ignore"))


def asn_dari_ip(ip):
    """Cari ASN asal IP publik dari RIPEstat; gagal berarti tidak diketahui."""
    if not is_public_global(ip):
        return "Tidak diketahui"

    kunci = str(ip)
    hasil = "Tidak diketahui"
    try:
        deadline = Deadline(DETAIL_DEADLINE_SECONDS)
        network = _ambil_json_detail(
            RIPESTAT_NETWORK_INFO.format(ip=quote(kunci, safe=":.")),
            deadline,
        )
        asns = network.get("data", {}).get("asns", [])
        if asns:
            asn = int(asns[0])
            hasil = f"AS{asn}"
            try:
                overview = _ambil_json_detail(
                    RIPESTAT_AS_OVERVIEW.format(asn=asn), deadline
                )
                holder = str(
                    overview.get("data", {}).get("holder", "")
                ).strip()
                if holder:
                    hasil = f"AS{asn} — {holder}"
            except (
                httpx.HTTPError,
                TimeoutError,
                OSError,
                ValueError,
                json.JSONDecodeError,
            ):
                pass
    except (
        httpx.HTTPError,
        TimeoutError,
        OSError,
        ValueError,
        json.JSONDecodeError,
    ):
        hasil = "Tidak diketahui"

    return hasil


def _teks_detail(value):
    teks = str(value or "").strip()
    return teks or "Tidak diketahui"


def detail_ip_dari_provider(ip):
    """Ambil ISP, layanan, kota, region, negara, dan ASN dari FreeIPAPI."""
    kosong = {
        "isp": "Tidak diketahui",
        "layanan": "Tidak diketahui",
        "kota": "Tidak diketahui",
        "region": "Tidak diketahui",
        "negara_provider": "Tidak diketahui",
        "asn": "Tidak diketahui",
    }
    if not is_public_global(ip):
        return kosong

    kunci = str(ip)
    sekarang = time.monotonic()
    with _detail_cache_lock:
        cached = _detail_cache.get(kunci)
        if cached and cached[0] > sekarang:
            return dict(cached[1])

    hasil = dict(kosong)
    try:
        deadline = Deadline(DETAIL_DEADLINE_SECONDS)
        data = _ambil_json_detail(
            FREEIPAPI_URL.format(ip=quote(kunci, safe=":.")), deadline
        )
        if not isinstance(data, dict):
            raise ValueError("Respons detail IP tidak valid.")

        organisasi = _teks_detail(data.get("asnOrganization"))
        hasil["isp"] = organisasi
        hasil["kota"] = _teks_detail(data.get("cityName"))
        hasil["region"] = _teks_detail(data.get("regionName"))

        kode_negara = str(data.get("countryCode") or "").strip().upper()
        nama_negara = _teks_detail(data.get("countryName"))
        if len(kode_negara) == 2 and kode_negara.isalpha():
            bendera = "".join(
                chr(0x1F1E6 + ord(huruf) - ord("A"))
                for huruf in kode_negara
            )
            nama_lokal = NAMA_NEGARA.get(kode_negara, nama_negara)
            hasil["negara_provider"] = (
                f"{nama_lokal} ({kode_negara}) {bendera}"
            )
        else:
            hasil["negara_provider"] = nama_negara

        asn_raw = str(data.get("asn") or "").strip().upper()
        if asn_raw.startswith("AS"):
            asn_raw = asn_raw[2:]
        if asn_raw.isdigit():
            hasil["asn"] = f"AS{int(asn_raw)}"
            if organisasi != "Tidak diketahui":
                hasil["asn"] += f" — {organisasi}"

        if data.get("isProxy") is True:
            hasil["layanan"] = "Data Center/Transit atau Proxy/VPN"
        elif data.get("isProxy") is False:
            hasil["layanan"] = "Tidak terdeteksi proxy/hosting"
    except (
        httpx.HTTPError,
        TimeoutError,
        OSError,
        ValueError,
        json.JSONDecodeError,
    ):
        hasil = dict(kosong)

    if hasil["asn"] == "Tidak diketahui":
        hasil["asn"] = asn_dari_ip(ip)

    with _detail_cache_lock:
        _detail_cache[kunci] = (
            sekarang + DETAIL_CACHE_SECONDS,
            dict(hasil),
        )
    return hasil


def deteksi_ip_pengguna(headers, remote_addr, trusted=None):
    """Deteksi IP dari headers request dan remote address.

    `headers` adalah mapping header request. Untuk kompatibilitas pemanggil
    lama, string diperlakukan sebagai nilai X-Forwarded-For.
    """
    if isinstance(headers, str) or headers is None:
        headers = {"x-forwarded-for": headers or ""}
    return resolve_client_ip(headers, remote_addr, trusted=trusted)


def klasifikasi_ip(ip):
    jenis = _klasifikasi_bersama(ip)

    return {
        "ip": str(ip),
        "versi": f"IPv{ip.version}",
        "jenis": jenis,
    }


def info_ip_pengguna(headers, remote_addr, trusted=None, detail_lookup=None):
    if isinstance(headers, str) or headers is None:
        headers = {"x-forwarded-for": headers or ""}
    ip, sumber = deteksi_ip_pengguna(headers, remote_addr, trusted=trusted)
    if ip is None:
        return None

    hasil = klasifikasi_ip(ip)
    detail = (detail_lookup or detail_ip_dari_provider)(ip)
    hasil.update(detail)
    negara_provider = hasil.pop("negara_provider", "Tidak diketahui")
    hasil["negara"] = (
        negara_provider
        if negara_provider != "Tidak diketahui"
        else negara_dari_header(headers, sumber)
    )
    hasil["sumber"] = sumber
    return hasil
