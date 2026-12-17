"""Generator rule OpenClash dan daftar fake-IP filter.

Tool ini murni lokal: tidak ada request eksternal. Input satu entri per
baris dapat berupa domain, URL, wildcard domain, IP tunggal, atau CIDR.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse


MODE_DOMAIN = ("DOMAIN-SUFFIX", "DOMAIN", "DOMAIN-KEYWORD")
_KEYWORD_UMUM = {"com", "net", "org", "www", "api", "cdn", "google", "video"}
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _validasi_grup(grup: str) -> str:
    grup = (grup or "").strip()
    if not grup:
        raise ValueError("Nama grup tidak boleh kosong.")
    if len(grup) > 64:
        raise ValueError("Nama grup maksimal 64 karakter.")
    if any(karakter in grup for karakter in (",", "\n", "\r", "#")):
        raise ValueError("Nama grup tidak boleh mengandung koma, pagar, atau baris baru.")
    if grup.startswith("-"):
        raise ValueError("Nama grup tidak boleh diawali tanda minus.")
    return grup


def _normalisasi_domain(nilai: str) -> str:
    domain = nilai.strip().lower().rstrip(".")
    if not domain:
        raise ValueError("domain kosong")
    if any(karakter.isspace() for karakter in domain):
        raise ValueError("domain mengandung spasi")
    if "_" in domain:
        raise ValueError("domain tidak boleh mengandung underscore")
    try:
        domain_ascii = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("domain/IDNA tidak valid") from exc
    if len(domain_ascii) > 253:
        raise ValueError("domain terlalu panjang")
    label = domain_ascii.split(".")
    if any(not _LABEL_RE.fullmatch(item) for item in label):
        raise ValueError("label domain tidak valid")
    # Angka semua dengan titik biasanya percobaan IPv4 yang salah ketik,
    # misalnya 999.1.1.1. Jangan diam-diam mengubahnya jadi rule domain.
    if len(label) == 4 and all(item.isdigit() for item in label):
        raise ValueError("alamat IPv4 tidak valid")
    return domain_ascii


def _hostname_dari_url(nilai: str) -> str | None:
    if "://" in nilai:
        parsed = urlparse(nilai)
        if not parsed.hostname:
            raise ValueError("URL tidak mempunyai hostname")
        return parsed.hostname
    # Bentuk ringkas contoh.com/path juga sering ditempel pengguna.
    if "/" in nilai and not any(karakter.isspace() for karakter in nilai):
        calon = nilai.split("/", 1)[0].split("@")[-1]
        # Buang port bila ada; IPv6 dalam URL ringkas tidak didukung di sini.
        if calon.count(":") == 1:
            calon = calon.split(":", 1)[0]
        if "." in calon:
            return calon
    return None


def _tambah_unik(daftar: list[str], nilai: str) -> None:
    if nilai not in daftar:
        daftar.append(nilai)


def buat_rule_openclash(
    teks: str,
    grup: str = "Bypass",
    mode_domain: str = "DOMAIN-SUFFIX",
) -> dict:
    """Buat rule OpenClash dari daftar multiline.

    Baris invalid dikumpulkan di ``ditolak`` dan tidak menggagalkan baris
    lain. Nama grup/mode yang invalid adalah error form secara keseluruhan.
    """
    grup = _validasi_grup(grup)
    mode_domain = (mode_domain or "").strip().upper()
    if mode_domain not in MODE_DOMAIN:
        raise ValueError("Mode domain tidak dikenal.")

    plain_rules: list[str] = []
    fake_ip_filter: list[str] = []
    ditolak: list[dict[str, str]] = []
    peringatan: list[str] = []

    for baris_asli in (teks or "").splitlines():
        baris = baris_asli.strip()
        if not baris or baris.startswith("#"):
            continue

        try:
            # IP tunggal dan CIDR dicek lebih dulu agar tanda / pada CIDR
            # tidak disalahartikan sebagai path URL.
            if "/" in baris and "://" not in baris:
                try:
                    jaringan = ipaddress.ip_network(baris, strict=False)
                except ValueError:
                    jaringan = None
                if jaringan is not None:
                    alamat = ipaddress.ip_address(baris.split("/", 1)[0])
                    if alamat != jaringan.network_address:
                        _tambah_unik(
                            peringatan,
                            f"{baris} dinormalisasi ke network {jaringan.with_prefixlen} "
                            "karena input mengandung host bits.",
                        )
                    if (jaringan.version == 4 and jaringan.prefixlen < 8) or (
                        jaringan.version == 6 and jaringan.prefixlen < 16
                    ):
                        _tambah_unik(
                            peringatan,
                            f"CIDR {jaringan.with_prefixlen} sangat luas; pastikan memang "
                            "seluas itu yang ingin diarahkan ke grup ini.",
                        )
                    jenis = "IP-CIDR" if jaringan.version == 4 else "IP-CIDR6"
                    _tambah_unik(
                        plain_rules,
                        f"{jenis},{jaringan.with_prefixlen},{grup},no-resolve",
                    )
                    continue

            try:
                ip = ipaddress.ip_address(baris)
            except ValueError:
                ip = None
            if ip is not None:
                if getattr(ip, "scope_id", None):
                    raise ValueError("IP dengan zone ID tidak didukung")
                prefix = 32 if ip.version == 4 else 128
                jenis = "IP-CIDR" if ip.version == 4 else "IP-CIDR6"
                _tambah_unik(plain_rules, f"{jenis},{ip}/{prefix},{grup},no-resolve")
                continue

            wildcard = False
            nilai = baris
            if nilai.startswith("*.") or nilai.startswith("+."):
                wildcard = True
                nilai = nilai[2:]
            else:
                hostname = _hostname_dari_url(nilai)
                if hostname is not None:
                    nilai = hostname

            if mode_domain == "DOMAIN-KEYWORD" and not wildcard:
                keyword = nilai.strip().lower().rstrip(".")
                if (
                    not keyword
                    or len(keyword) > 253
                    or any(karakter.isspace() or karakter == "," for karakter in keyword)
                ):
                    raise ValueError("keyword tidak boleh mengandung spasi atau koma")
                if len(keyword) < 4 or keyword in _KEYWORD_UMUM:
                    _tambah_unik(
                        peringatan,
                        f"Keyword '{keyword}' sangat umum/pendek dan bisa mengenai "
                        "banyak domain yang tidak dimaksud.",
                    )
                _tambah_unik(plain_rules, f"DOMAIN-KEYWORD,{keyword},{grup}")
                continue

            domain = _normalisasi_domain(nilai)
            mode_efektif = "DOMAIN-SUFFIX" if wildcard else mode_domain
            if wildcard and mode_domain != "DOMAIN-SUFFIX":
                _tambah_unik(
                    peringatan,
                    "Input wildcard diperlakukan sebagai DOMAIN-SUFFIX, bukan mode "
                    f"{mode_domain}.",
                )
            if domain.startswith("www.") and mode_efektif == "DOMAIN-SUFFIX":
                _tambah_unik(
                    peringatan,
                    f"{domain} tidak diubah menjadi domain root; DOMAIN-SUFFIX "
                    "untuk www hanya mencakup www dan subdomain di bawahnya.",
                )
            _tambah_unik(plain_rules, f"{mode_efektif},{domain},{grup}")
            _tambah_unik(fake_ip_filter, f"+.{domain}")
        except ValueError as exc:
            ditolak.append({"baris": baris_asli.strip(), "alasan": str(exc)})

    custom_rules = [f"- {rule}" for rule in plain_rules]
    fake_ip_yaml = ""
    if fake_ip_filter:
        item = "\n".join(f'    - "{nilai}"' for nilai in fake_ip_filter)
        fake_ip_yaml = f"dns:\n  fake-ip-filter:\n{item}"

    return {
        "grup": grup,
        "mode_domain": mode_domain,
        "plain_rules": plain_rules,
        "custom_rules": custom_rules,
        "fake_ip_filter": fake_ip_filter,
        "plain_rules_text": "\n".join(plain_rules),
        "custom_rules_text": "\n".join(custom_rules),
        "fake_ip_filter_text": "\n".join(fake_ip_filter),
        "fake_ip_yaml": fake_ip_yaml,
        "ditolak": ditolak,
        "peringatan": peringatan,
        "jumlah_rule": len(plain_rules),
    }
