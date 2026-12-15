import concurrent.futures
import ipaddress
import re
import secrets

from external_limits import Deadline
from tools.DNS.dns_lookup.service_dns import (
    klasifikasi_hasil_resolver,
    kunci_record,
    lookup_via_direct_doh,
)


COMMON_SUBDOMAINS = (
    "www",
    "mail",
    "admin",
    "api",
    "blog",
    "shop",
    "dev",
    "ftp",
    "test",
    "portal",
    "app",
    "docs",
    "support",
    "staging",
    "status",
    "cdn",
    "static",
    "media",
    "news",
    "forum",
    "store",
    "webmail",
    "vpn",
    "cloud",
    "mobile",
    "beta",
    "auth",
    "login",
    "smtp",
    "api-v1",
)
MAX_WORKERS = 5
SUBDOMAIN_DEADLINE_SECONDS = 20
# Subdomain bisa hidup hanya lewat IPv6 (AAAA) atau hanya alias
# (CNAME tanpa A/AAAA), jadi ketiganya dicek, bukan A saja.
RECORD_TYPES_CHECKED = ("A", "AAAA", "CNAME")
_FAKE_IP_NETWORK = ipaddress.ip_network("198.18.0.0/15")


def _normalize_domain(target):
    try:
        domain = target.strip().rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise ValueError("Nama domain tidak valid.") from error

    labels = domain.split(".")
    if (
        len(labels) < 2
        or len(domain) > 253
        or any(
            not label
            or len(label) > 63
            or not re.fullmatch(r"[a-z0-9-]+", label)
            or label.startswith("-")
            or label.endswith("-")
            for label in labels
        )
    ):
        raise ValueError("Masukkan nama domain yang valid, misalnya example.com.")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    raise ValueError("Masukkan nama domain, bukan alamat IP.")


def _records_valid(result):
    """Saring record A/AAAA/CNAME yang masuk akal dari satu jawaban."""
    records = {}
    for record in result.get("records", []):
        record_type = str(record.get("type", "")).upper()
        data = str(record.get("data", "")).strip()
        if record_type not in RECORD_TYPES_CHECKED or not data:
            continue
        if record_type in ("A", "AAAA"):
            try:
                parsed = ipaddress.ip_address(data)
            except ValueError:
                continue
            # Abaikan fake-IP OpenClash bila suatu saat muncul dari resolver.
            if parsed.version == 4 and parsed in _FAKE_IP_NETWORK:
                continue
            data = parsed.compressed
        else:
            data = data.lower().rstrip(".")
        records[(record_type, data)] = {"type": record_type, "data": data}
    urutan = {name: index for index, name in enumerate(RECORD_TYPES_CHECKED)}
    return sorted(
        records.values(), key=lambda item: (urutan[item["type"]], item["data"])
    )


def _lookup_name(name, deadline=None):
    """Cek A/AAAA/CNAME satu nama.

    State hasil: ``ditemukan`` (ada record), ``tidak_ada`` (semua query
    dijawab NXDOMAIN/NOERROR kosong), atau ``error`` (SERVFAIL/REFUSED/
    timeout/deadline tanpa record) — error bukan berarti tidak ada.
    """
    records = {}
    errors = []
    for record_type in RECORD_TYPES_CHECKED:
        if record_type == "CNAME" and any(
            item["type"] == "CNAME" for item in records.values()
        ):
            # Rantai CNAME sudah terlihat dari jawaban A/AAAA.
            continue
        if deadline is not None and deadline.remaining() <= 0:
            errors.append(
                f"{record_type}: batas waktu pemeriksaan habis (timeout)"
            )
            break
        try:
            result = lookup_via_direct_doh(
                name, record_type, deadline=deadline
            )
        except (TimeoutError, OSError, ValueError) as error:
            errors.append(f"{record_type}: Query gagal: {error}")
            continue

        kelas = klasifikasi_hasil_resolver(result)
        if kelas == "ada_record":
            valid = _records_valid(result)
            if valid:
                for record in valid:
                    records[(record["type"], record["data"])] = record
            else:
                errors.append(
                    f"{record_type}: jawaban resolver tidak berisi "
                    "record yang valid"
                )
        elif kelas == "gagal":
            errors.append(f"{record_type}: {result.get('status', 'gagal')}")
        elif kelas == "nxdomain" and not records:
            # Nama tidak ada; jenis record lain pasti ikut tidak ada.
            break
        # tanpa_record: jenis ini kosong, lanjut cek jenis berikutnya.

    urutan = {name_: index for index, name_ in enumerate(RECORD_TYPES_CHECKED)}
    daftar = sorted(
        records.values(), key=lambda item: (urutan[item["type"]], item["data"])
    )
    if daftar:
        state = "ditemukan"
    elif errors:
        state = "error"
    else:
        state = "tidak_ada"
    return {
        "subdomain": name,
        "records": daftar,
        "addresses": [
            record["data"]
            for record in daftar
            if record["type"] in ("A", "AAAA")
        ],
        "cnames": [
            record["data"] for record in daftar if record["type"] == "CNAME"
        ],
        "state": state,
        "errors": errors,
    }


def _probe_wildcard(domain, deadline=None):
    """Deteksi wildcard DNS lewat nama acak yang hampir pasti tidak ada.

    Bila nama acak saja dijawab record, domain memakai wildcard
    (*.domain) dan semua nama akan terlihat "hidup"; kandidat yang
    recordnya persis sama dengan jawaban probe tidak boleh dihitung
    sebagai subdomain sungguhan.
    """
    probe_name = f"wildcard-probe-{secrets.token_hex(6)}.{domain}"
    hasil = _lookup_name(probe_name, deadline=deadline)
    return {
        "detected": bool(hasil["records"]),
        "unknown": hasil["state"] == "error",
        "probe": probe_name,
        "records": hasil["records"],
        "errors": hasil["errors"],
    }


def find_subdomains(target):
    domain = _normalize_domain(target)
    names = [f"{label}.{domain}" for label in COMMON_SUBDOMAINS]

    deadline = Deadline(SUBDOMAIN_DEADLINE_SECONDS)
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        probe_future = executor.submit(_probe_wildcard, domain, deadline)
        answers = list(executor.map(
            lambda name: _lookup_name(name, deadline=deadline),
            names,
        ))
        wildcard = probe_future.result()

    kunci_wildcard = (
        kunci_record(wildcard["records"]) if wildcard["detected"] else None
    )
    found = []
    wildcard_matches = []
    errors = []
    absent = 0
    for answer in answers:
        if answer["records"]:
            item = {
                "subdomain": answer["subdomain"],
                "addresses": answer["addresses"],
                "cnames": answer["cnames"],
                "records": answer["records"],
                "errors": answer["errors"],
            }
            if (
                kunci_wildcard is not None
                and kunci_record(answer["records"]) == kunci_wildcard
            ):
                item["status"] = "Wildcard"
                wildcard_matches.append(item)
            else:
                item["status"] = "Hidup"
                found.append(item)
        elif answer["state"] == "error":
            errors.append({
                "subdomain": answer["subdomain"],
                "detail": "; ".join(answer["errors"]),
                "status": "Tidak dapat dipastikan",
            })
        else:
            absent += 1

    return {
        "domain": domain,
        "checked": len(COMMON_SUBDOMAINS),
        "total": len(COMMON_SUBDOMAINS),
        "found": found,
        "wildcard": wildcard,
        "wildcard_matches": wildcard_matches,
        "errors": errors,
        "error_count": len(errors),
        "absent": absent,
        "record_types": list(RECORD_TYPES_CHECKED),
    }
