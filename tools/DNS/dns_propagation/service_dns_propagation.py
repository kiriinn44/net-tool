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
    klasifikasi_hasil_resolver,
    kunci_record,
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
    # Awalan www TIDAK dibuang: www.example.com adalah hostname yang
    # berbeda dari example.com dan recordnya bisa berbeda, jadi yang
    # dicek harus persis nama yang dimasukkan pengguna.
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
        # SERVFAIL/REFUSED/timeout = gagal (belum dapat dinilai),
        # NXDOMAIN/NOERROR kosong = menjawab tanpa record (belum
        # tersebar). Keduanya tidak boleh dicampur.
        kelas = klasifikasi_hasil_resolver(response)
        if kelas == "ada_record":
            status = "Berhasil"
            detail = ""
        elif kelas == "tanpa_record":
            status = "Tidak ada record"
            detail = ""
        elif kelas == "nxdomain":
            status = "Tidak ditemukan (NXDOMAIN)"
            detail = ""
        else:
            status = "Gagal"
            detail = response["status"]
            if detail.startswith("Query gagal: "):
                detail = detail[len("Query gagal: "):]
    except ValueError as error:
        records = []
        kelas = "gagal"
        status = "Gagal"
        detail = str(error)

    return {
        "resolver": resolver["label"],
        "lokasi": resolver["location"],
        "records": records,
        "status": status,
        "kelas": kelas,
        "detail": detail,
        "waktu_respon_ms": round((time.perf_counter() - mulai) * 1000, 1),
    }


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

    # Konsensus dari kesamaan isi record (tanpa TTL/urutan), bukan
    # sekadar NOERROR. Resolver gagal dihitung terpisah dari yang
    # menjawab berbeda/kosong alias belum tersebar.
    frekuensi = {}
    for result in results:
        if result["kelas"] == "ada_record":
            key = kunci_record(result["records"], record_type)
            frekuensi[key] = frekuensi.get(key, 0) + 1

    key_terbanyak = max(frekuensi, key=frekuensi.get) if frekuensi else None
    tersebar = frekuensi.get(key_terbanyak, 0) if key_terbanyak is not None else 0
    gagal = berbeda = tanpa_record = 0
    for result in results:
        if result["kelas"] == "gagal":
            gagal += 1
            result["hasil"] = "-"
        elif result["kelas"] in ("tanpa_record", "nxdomain"):
            tanpa_record += 1
            result["hasil"] = "-"
        else:
            result["status"] = (
                "Sesuai"
                if kunci_record(result["records"], record_type)
                == key_terbanyak
                else "Berbeda"
            )
            if result["status"] == "Berbeda":
                berbeda += 1
            result["hasil"] = "; ".join(
                f"{record['type']}: {record['data']}"
                for record in result["records"]
            )

    total = len(RESOLVERS)
    if tersebar == total:
        warna = "green"
    elif tersebar >= 3 or (tersebar > 0 and tersebar + gagal == total):
        # Semua resolver yang menjawab sudah sesuai, sisanya hanya
        # gagal dihubungi sehingga belum dapat dinilai.
        warna = "yellow"
    else:
        warna = "red"

    kesimpulan = f"Sudah tersebar ke {tersebar} dari {total} resolver"
    rincian = []
    if berbeda:
        rincian.append(
            f"{berbeda} resolver masih memberi jawaban berbeda "
            "(belum tersebar)"
        )
    if tanpa_record:
        rincian.append(
            f"{tanpa_record} resolver menjawab tanpa record "
            f"{record_type} (belum tersebar)"
        )
    if gagal:
        rincian.append(
            f"{gagal} resolver gagal dihubungi "
            "(belum dapat dinilai, bukan belum tersebar)"
        )
    if rincian:
        kesimpulan += "; " + "; ".join(rincian)

    return {
        "domain": domain,
        "record_type": record_type,
        "resolvers": results,
        "tersebar": tersebar,
        "berbeda": berbeda,
        "tanpa_record": tanpa_record,
        "gagal": gagal,
        "total_resolver": total,
        "persentase": round(tersebar * 100 / total) if total else 0,
        "kesimpulan": kesimpulan,
        "warna": warna,
    }
