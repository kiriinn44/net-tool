import ipaddress
import re
import time
from concurrent.futures import ThreadPoolExecutor

from external_limits import Deadline
from tools.DNS.dns_lookup.service_dns import (
    DOH_DEADLINE_SECONDS,
    DOH_RESOLVERS,
    _lookup_resolver,
    _normalisasi_nama,
)


RESOLVER_LABELS = {
    "Cloudflare DNS-over-HTTPS": "Cloudflare",
    "Google DNS-over-HTTPS": "Google",
    "Quad9": "Quad9",
    "OpenDNS": "OpenDNS",
    "AdGuard": "AdGuard",
}
RESOLVERS = tuple(
    {
        "name": resolver["name"],
        "label": RESOLVER_LABELS[resolver["name"]],
        "location": "Global (anycast)",
        "endpoint": f"https://{resolver['hostname']}{resolver['path']}",
        "config": resolver,
    }
    for resolver in DOH_RESOLVERS
)
RECORD_TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "TXT": 16, "NS": 2}


def normalisasi_domain(target):
    domain = re.sub(r"\s+", "", target.strip())
    domain = re.sub(r"^https?://", "", domain, flags=re.IGNORECASE)
    domain = re.sub(r"^www\.", "", domain, flags=re.IGNORECASE)
    domain = re.split(r"[/;?#]", domain, maxsplit=1)[0].rstrip(".")
    if not domain:
        raise ValueError("Masukkan nama domain yang valid.")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return _normalisasi_nama(domain)
    raise ValueError("Masukkan nama domain, bukan alamat IP.")


def _cek_satu_resolver(resolver, domain, record_type, deadline=None):
    mulai = time.perf_counter()
    try:
        response = _lookup_resolver(
            resolver["config"],
            domain,
            record_type,
            deadline=deadline,
        )
        records = [
            {"type": record["type"], "data": str(record["data"])}
            for record in response["records"]
        ]
        if response["success"] and records:
            status = "Berhasil"
            detail = ""
        elif response["success"]:
            status = "Tidak ada record"
            detail = ""
        elif response["status"].startswith("Query gagal: "):
            status = "Gagal"
            detail = response["status"][len("Query gagal: "):]
        else:
            status = response["status"]
            detail = ""
    except ValueError as error:
        records = []
        status = "Gagal"
        detail = str(error)

    return {
        "resolver": resolver["label"],
        "lokasi": resolver["location"],
        "records": records,
        "status": status,
        "detail": detail,
        "waktu_respon_ms": round((time.perf_counter() - mulai) * 1000, 1),
    }


def _record_key(records):
    normalized = []
    for record in records:
        value = " ".join(record["data"].split())
        if record["type"] == "TXT":
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
        else:
            value = value.lower().rstrip(".")
        normalized.append((record["type"], value))
    return tuple(sorted(normalized))


def cek_propagasi_dns(target, record_type):
    record_type = record_type.strip().upper()
    if record_type not in RECORD_TYPES:
        raise ValueError("Pilih record A, AAAA, CNAME, MX, TXT, atau NS.")
    domain = normalisasi_domain(target)

    deadline = Deadline(DOH_DEADLINE_SECONDS)
    with ThreadPoolExecutor(max_workers=len(RESOLVERS)) as executor:
        results = list(executor.map(
            lambda resolver: _cek_satu_resolver(
                resolver, domain, record_type, deadline=deadline
            ),
            RESOLVERS,
        ))

    frekuensi = {}
    for result in results:
        if result["status"] == "Berhasil":
            key = _record_key(result["records"])
            frekuensi[key] = frekuensi.get(key, 0) + 1

    key_terbanyak = max(frekuensi, key=frekuensi.get) if frekuensi else None
    tersebar = frekuensi.get(key_terbanyak, 0) if key_terbanyak is not None else 0
    for result in results:
        if result["status"] != "Berhasil":
            result["hasil"] = "-"
            continue
        result["status"] = (
            "Sesuai"
            if _record_key(result["records"]) == key_terbanyak
            else "Berbeda"
        )
        result["hasil"] = "; ".join(
            f"{record['type']}: {record['data']}"
            for record in result["records"]
        )

    if tersebar == len(RESOLVERS):
        warna = "green"
    elif tersebar >= 3:
        warna = "yellow"
    else:
        warna = "red"

    return {
        "domain": domain,
        "record_type": record_type,
        "resolvers": results,
        "tersebar": tersebar,
        "total_resolver": len(RESOLVERS),
        "kesimpulan": (
            f"Sudah tersebar ke {tersebar} dari {len(RESOLVERS)} resolver"
        ),
        "warna": warna,
    }
