import base64
import concurrent.futures
import httpx
import ipaddress
import json
import re
import socket
import struct
import time

from external_limits import Deadline, DeadlineExceeded, read_response_limited


# Endpoint DoH dihubungi langsung ke IP bootstrap agar hostname resolver
# tidak di-resolve oleh DNS sistem. Ini penting di jaringan OpenClash
# fake-IP: query DNS lokal untuk hostname DoH bisa dijawab 198.18.x.x.
# TLS SNI dan verifikasi sertifikat tetap memakai hostname asli, sedangkan
# trust_env=False + proxy=None memastikan proxy sistem tidak ikut dipakai.
DOH_RESOLVERS = (
    {
        "name": "Cloudflare DNS-over-HTTPS",
        "hostname": "cloudflare-dns.com",
        "path": "/dns-query",
        "bootstrap_ips": ("1.1.1.1", "1.0.0.1"),
        "format": "json",
        "http2": False,
    },
    {
        "name": "Google DNS-over-HTTPS",
        "hostname": "dns.google",
        "path": "/resolve",
        "bootstrap_ips": ("8.8.8.8", "8.8.4.4"),
        "format": "json",
        "http2": False,
    },
    {
        "name": "Quad9",
        "hostname": "dns.quad9.net",
        "path": "/dns-query",
        "bootstrap_ips": ("9.9.9.9", "149.112.112.112"),
        "format": "wire",
        "http2": True,
    },
    {
        "name": "OpenDNS",
        "hostname": "dns.opendns.com",
        "path": "/dns-query",
        "bootstrap_ips": ("208.67.222.222", "208.67.220.220"),
        "format": "wire",
        "http2": False,
    },
    {
        "name": "AdGuard",
        "hostname": "dns.adguard-dns.com",
        "path": "/dns-query",
        "bootstrap_ips": ("94.140.14.14", "94.140.15.15"),
        "format": "wire",
        "http2": False,
    },
)
DOH_URLS = tuple(
    (resolver["name"], f"https://{resolver['hostname']}{resolver['path']}")
    for resolver in DOH_RESOLVERS
)
DOH_TIMEOUT_SECONDS = 8
DOH_DEADLINE_SECONDS = 12
MAX_DOH_RESPONSE_BYTES = 256 * 1024


RECORD_TYPES = {
    "A": 1,
    "AAAA": 28,
    "CNAME": 5,
    "MX": 15,
    "NS": 2,
    "TXT": 16,
    "SOA": 6,
    "CAA": 257,
    "PTR": 12,
}
RECORD_DESCRIPTIONS = {
    "A": "Menghubungkan nama domain ke alamat IPv4.",
    "AAAA": "Menghubungkan nama domain ke alamat IPv6.",
    "CNAME": "Membuat alias yang menunjuk ke nama domain lain.",
    "MX": "Menentukan server yang menerima email untuk domain.",
    "NS": "Menunjukkan nameserver otoritatif untuk domain atau zona.",
    "TXT": "Menyimpan teks, umum dipakai untuk verifikasi dan kebijakan email.",
    "SOA": "Berisi informasi utama zona, termasuk serial dan timer refresh.",
    "CAA": "Menentukan otoritas sertifikat yang boleh menerbitkan sertifikat TLS.",
    "PTR": "Pencarian balik alamat IP menuju nama domain.",
}
STATUS_MESSAGES = {
    0: "NOERROR - query DNS berhasil.",
    1: "FORMERR - format query DNS tidak valid.",
    2: "SERVFAIL - server DNS gagal memproses query.",
    3: "NXDOMAIN - nama domain tidak ditemukan.",
    4: "NOTIMP - jenis query tidak didukung.",
    5: "REFUSED - query ditolak server DNS.",
}


def _normalisasi_nama(target):
    if any(character.isspace() for character in target):
        raise ValueError("Nama domain tidak boleh mengandung spasi.")
    try:
        nama = target.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as e:
        raise ValueError("Nama domain tidak valid.") from e

    labels = nama.split(".")
    if (
        not nama
        or len(nama) > 253
        or any(
            not label
            or len(label) > 63
            or not re.fullmatch(r"[a-z0-9_-]+", label)
            or label.startswith("-")
            or label.endswith("-")
            for label in labels
        )
    ):
        raise ValueError("Nama domain tidak valid.")
    return nama


def _request_doh(resolver, params, accept, deadline=None):
    """Request DoH direct ke IP bootstrap, tanpa proxy dan DNS sistem."""
    last_error = None
    for bootstrap_ip in resolver["bootstrap_ips"]:
        timeout = (
            deadline.timeout(DOH_TIMEOUT_SECONDS)
            if deadline is not None
            else DOH_TIMEOUT_SECONDS
        )
        try:
            with httpx.Client(
                http2=resolver["http2"],
                timeout=timeout,
                trust_env=False,
                proxy=None,
            ) as client:
                with client.stream(
                    "GET",
                    f"https://{bootstrap_ip}{resolver['path']}",
                    params=params,
                    headers={
                        "Accept": accept,
                        "Host": resolver["hostname"],
                    },
                    extensions={"sni_hostname": resolver["hostname"]},
                ) as response:
                    response.raise_for_status()
                    if deadline is not None:
                        deadline.check()
                    return read_response_limited(
                        response, MAX_DOH_RESPONSE_BYTES
                    )
        except DeadlineExceeded:
            raise
        except (httpx.HTTPError, ValueError) as error:
            last_error = error
    raise last_error


def _ambil_json_dns(resolver, query_name, query_type, deadline=None):
    content = _request_doh(
        resolver,
        {"name": query_name, "type": query_type},
        "application/dns-json",
        deadline=deadline,
    )
    return json.loads(content.decode("utf-8", "replace"))


def _encode_dns_query(query_name, query_type):
    header = struct.pack("!HHHHHH", 0x4E54, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes((len(label),)) + label.encode("ascii")
        for label in query_name.rstrip(".").split(".")
    )
    question = labels + b"\0" + struct.pack(
        "!HH", RECORD_TYPES[query_type], 1
    )
    return header + question


def _decode_dns_name(message, offset):
    labels = []
    cursor = offset
    resume_offset = None
    visited = set()

    while True:
        if cursor >= len(message):
            raise ValueError("Respons DoH memiliki nama DNS yang terpotong.")
        length = message[cursor]
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(message):
                raise ValueError("Pointer kompresi DNS tidak lengkap.")
            pointer = ((length & 0x3F) << 8) | message[cursor + 1]
            if pointer >= len(message) or pointer in visited:
                raise ValueError("Pointer kompresi DNS tidak valid.")
            visited.add(pointer)
            if resume_offset is None:
                resume_offset = cursor + 2
            cursor = pointer
            continue
        if length & 0xC0:
            raise ValueError("Label DNS memiliki format yang tidak valid.")
        cursor += 1
        if length == 0:
            if resume_offset is None:
                resume_offset = cursor
            break
        end = cursor + length
        if end > len(message):
            raise ValueError("Label DNS terpotong.")
        labels.append(message[cursor:end].decode("ascii", "replace"))
        cursor = end

    name = ".".join(labels)
    return (name + "." if name else "."), resume_offset


def _decode_dns_record_data(message, record_type, offset, length):
    end = offset + length
    if end > len(message):
        raise ValueError("Data record DNS terpotong.")
    if record_type == 1 and length == 4:
        return socket.inet_ntop(socket.AF_INET, message[offset:end])
    if record_type == 28 and length == 16:
        return socket.inet_ntop(socket.AF_INET6, message[offset:end])
    if record_type in (2, 5, 12):
        return _decode_dns_name(message, offset)[0]
    if record_type == 15 and length >= 3:
        preference = struct.unpack_from("!H", message, offset)[0]
        exchange = _decode_dns_name(message, offset + 2)[0]
        return f"{preference} {exchange}"
    if record_type == 16:
        chunks = []
        cursor = offset
        while cursor < end:
            chunk_length = message[cursor]
            cursor += 1
            if cursor + chunk_length > end:
                raise ValueError("Segmen TXT DNS terpotong.")
            chunks.append(message[cursor:cursor + chunk_length].decode("utf-8", "replace"))
            cursor += chunk_length
        return '"' + "".join(chunks).replace('"', '\\"') + '"'
    if record_type == 6:
        mname, cursor = _decode_dns_name(message, offset)
        rname, cursor = _decode_dns_name(message, cursor)
        if cursor + 20 > end:
            raise ValueError("Data SOA DNS terpotong.")
        timers = struct.unpack_from("!IIIII", message, cursor)
        return " ".join((mname, rname, *(str(value) for value in timers)))
    if record_type == 257 and length >= 2:
        flags = message[offset]
        tag_length = message[offset + 1]
        if offset + 2 + tag_length > end:
            raise ValueError("Tag CAA DNS terpotong.")
        tag = message[offset + 2:offset + 2 + tag_length].decode("ascii", "replace")
        value = message[offset + 2 + tag_length:end].decode("utf-8", "replace")
        return f'{flags} {tag} "{value}"'
    return base64.b64encode(message[offset:end]).decode("ascii")


def _parse_dns_wire_response(message):
    if len(message) < 12:
        raise ValueError("Respons DoH terlalu pendek.")
    identifier, flags, question_count, answer_count, _, _ = struct.unpack_from(
        "!HHHHHH", message
    )
    if identifier != 0x4E54 or not flags & 0x8000:
        raise ValueError("Respons DoH tidak cocok dengan query.")

    offset = 12
    for _ in range(question_count):
        _, offset = _decode_dns_name(message, offset)
        if offset + 4 > len(message):
            raise ValueError("Bagian pertanyaan DNS terpotong.")
        offset += 4

    answers = []
    for _ in range(answer_count):
        name, offset = _decode_dns_name(message, offset)
        if offset + 10 > len(message):
            raise ValueError("Bagian jawaban DNS terpotong.")
        record_type, _, ttl, data_length = struct.unpack_from("!HHIH", message, offset)
        offset += 10
        data = _decode_dns_record_data(message, record_type, offset, data_length)
        answers.append({
            "name": name,
            "type": record_type,
            "TTL": ttl,
            "data": data,
        })
        offset += data_length

    return {"Status": flags & 0x000F, "Answer": answers}


def _ambil_dns_wire(resolver, query_name, query_type, deadline=None):
    message = _encode_dns_query(query_name, query_type)
    encoded_message = base64.urlsafe_b64encode(message).decode("ascii").rstrip("=")
    content = _request_doh(
        resolver,
        {"dns": encoded_message},
        "application/dns-message",
        deadline=deadline,
    )
    return _parse_dns_wire_response(content)


def _parse_records(data, query_name):
    if not isinstance(data, dict) or not isinstance(data.get("Status"), int):
        raise ValueError("Resolver mengirim respons DNS yang tidak valid.")
    answers = data.get("Answer", [])
    if not isinstance(answers, list):
        raise ValueError("Resolver mengirim daftar jawaban DNS yang tidak valid.")

    records = []
    for answer in answers:
        if not isinstance(answer, dict) or "data" not in answer:
            continue
        code = answer.get("type")
        record_name = next(
            (name for name, value in RECORD_TYPES.items() if value == code),
            f"TYPE{code}",
        )
        records.append({
            "name": answer.get("name", query_name),
            "type": record_name,
            "ttl": answer.get("TTL", "-"),
            "data": answer["data"],
        })
    return data["Status"], records


def _lookup_resolver(resolver, query_name, query_type, deadline=None):
    try:
        if resolver["format"] == "json":
            data = _ambil_json_dns(resolver, query_name, query_type, deadline=deadline)
        else:
            data = _ambil_dns_wire(resolver, query_name, query_type, deadline=deadline)
        status_code, records = _parse_records(data, query_name)
        return {
            "resolver": resolver["name"],
            "status": STATUS_MESSAGES.get(
                status_code, f"Status DNS tidak dikenal: {status_code}."
            ),
            "status_code": status_code,
            "records": records,
            "success": status_code == 0,
        }
    except (
        httpx.HTTPError,
        httpx.InvalidURL,
        TimeoutError,
        OSError,
        json.JSONDecodeError,
        ValueError,
        struct.error,
    ) as error:
        return {
            "resolver": resolver["name"],
            "status": f"Query gagal: {error}",
            "status_code": None,
            "records": [],
            "success": False,
        }


# Kode status DNS yang berarti resolver gagal menjawab (bukan "record
# belum tersebar" dan bukan "record tidak ada"): FORMERR, SERVFAIL,
# NOTIMP, REFUSED. NXDOMAIN (3) adalah jawaban final bahwa nama tidak ada.
DNS_ERROR_STATUS_CODES = frozenset({1, 2, 4, 5})
_STATUS_NAME_TO_CODE = {
    "NOERROR": 0,
    "FORMERR": 1,
    "SERVFAIL": 2,
    "NXDOMAIN": 3,
    "NOTIMP": 4,
    "REFUSED": 5,
}


def status_code_hasil(result):
    """Kode status DNS dari hasil resolver; None bila query gagal total.

    Hasil lama/mock tanpa ``status_code`` tetap dikenali dari awalan
    teks statusnya.
    """
    code = result.get("status_code")
    if isinstance(code, int):
        return code
    status = str(result.get("status", ""))
    for name, value in _STATUS_NAME_TO_CODE.items():
        if status.startswith(name):
            return value
    return None


def klasifikasi_hasil_resolver(result):
    """Kelompokkan hasil satu resolver.

    Balikan: ``ada_record``, ``tanpa_record`` (NOERROR kosong),
    ``nxdomain``, atau ``gagal`` (transport/timeout/SERVFAIL/REFUSED/dll).
    Resolver ``gagal`` belum dapat dinilai propagasinya, jadi tidak boleh
    dicampur dengan resolver yang menjawab tetapi isinya berbeda/kosong.
    """
    code = status_code_hasil(result)
    if code in DNS_ERROR_STATUS_CODES:
        return "gagal"
    if code == 3:
        return "nxdomain"
    if code == 0:
        return "ada_record" if result.get("records") else "tanpa_record"
    if str(result.get("status", "")).startswith("Query gagal:"):
        return "gagal"
    if result.get("success"):
        return "ada_record" if result.get("records") else "tanpa_record"
    return "gagal"


def _normalisasi_nilai_record(record_type, data):
    value = " ".join(str(data).split())
    if record_type == "TXT":
        # Isi TXT peka huruf besar/kecil; tanda kutip pembungkus dari
        # sebagian resolver bukan bagian dari isinya.
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        return value
    if record_type in ("A", "AAAA"):
        try:
            return ipaddress.ip_address(value).compressed
        except ValueError:
            pass
    # Nama host tidak peka huruf dan titik akhir FQDN tidak bermakna.
    return value.lower().replace(". ", " ").rstrip(".")


def kunci_record(records, record_type=None):
    """Kunci kesamaan isi record, tanpa TTL dan tanpa urutan.

    Bila jawaban memuat record jenis yang ditanyakan, hanya jenis itu
    yang dibandingkan, supaya resolver yang ikut menyertakan rantai
    CNAME tidak dianggap berbeda dari yang hanya memberi record akhir.
    """
    normalized = [
        (
            str(record.get("type", "")).upper(),
            _normalisasi_nilai_record(
                str(record.get("type", "")).upper(), record.get("data", "")
            ),
        )
        for record in records or []
    ]
    if record_type:
        wanted = record_type.strip().upper()
        matching = [item for item in normalized if item[0] == wanted]
        if matching:
            normalized = matching
    return tuple(sorted(set(normalized)))


def ringkasan_propagasi(results, record_type=None):
    """Hitung propagasi dari kesamaan record, bukan sekadar NOERROR.

    Resolver yang memberi record sama dengan jawaban terbanyak
    (konsensus) dihitung tersebar. Resolver gagal, yang jawabannya
    berbeda, dan yang menjawab tanpa record dihitung terpisah.
    Setiap hasil diberi label ``propagasi_status`` untuk ditampilkan.
    """
    frekuensi = {}
    kunci_per_hasil = []
    for result in results:
        kelas = klasifikasi_hasil_resolver(result)
        key = (
            kunci_record(result.get("records"), record_type)
            if kelas == "ada_record"
            else None
        )
        kunci_per_hasil.append((kelas, key))
        if key is not None:
            frekuensi[key] = frekuensi.get(key, 0) + 1

    kunci_konsensus = (
        max(frekuensi, key=frekuensi.get) if frekuensi else None
    )
    propagated = frekuensi.get(kunci_konsensus, 0) if kunci_konsensus else 0
    failed = different = no_record = 0
    for result, (kelas, key) in zip(results, kunci_per_hasil):
        if kelas == "ada_record":
            if key == kunci_konsensus:
                result["propagasi_status"] = "Sesuai"
            else:
                result["propagasi_status"] = "Berbeda"
                different += 1
        elif kelas == "gagal":
            result["propagasi_status"] = "Gagal"
            failed += 1
        elif kelas == "nxdomain":
            result["propagasi_status"] = "Tidak ditemukan (NXDOMAIN)"
            no_record += 1
        else:
            result["propagasi_status"] = "Tidak ada record"
            no_record += 1

    total = len(results)
    return {
        "propagated": propagated,
        "failed": failed,
        "different": different,
        "no_record": no_record,
        "total": total,
        "percentage": round(propagated * 100 / total) if total else 0,
        "consensus_key": kunci_konsensus,
    }


def pilih_resolver_utama(results, record_type=None):
    """Pilih hasil utama: utamakan resolver yang benar-benar ada record.

    Di antara yang ada record, pilih yang sesuai konsensus terbanyak;
    jawaban NOERROR kosong tidak boleh mengalahkan resolver berrecord.
    """
    ringkasan = ringkasan_propagasi(results, record_type)
    for result in results:
        if result.get("propagasi_status") == "Sesuai":
            return result
    for result in results:
        if klasifikasi_hasil_resolver(result) == "ada_record":
            return result
    for result in results:
        if result.get("success"):
            return result
    return results[0] if results else None


def lookup_via_direct_doh(query_name, query_type, deadline=None):
    """Lookup satu record lewat DoH direct, Cloudflare lalu Google.

    Dipakai tool yang hanya butuh satu resolver agar tidak kembali ke DNS
    sistem/fake-IP. Hasil NXDOMAIN dianggap jawaban final; kegagalan
    transport dicoba ke resolver berikutnya.
    """
    if deadline is None:
        deadline = Deadline(DOH_DEADLINE_SECONDS)
    last_result = None
    for resolver in DOH_RESOLVERS[:2]:
        result = _lookup_resolver(
            resolver, query_name, query_type, deadline=deadline
        )
        last_result = result
        if result["success"] or result["status"].startswith("NXDOMAIN"):
            return result
    return last_result


def lookup_dns_global(target, record_type):
    target = target.strip()
    record_type = record_type.strip().upper()
    if not target:
        raise ValueError("Masukkan nama domain atau alamat IP.")
    if record_type not in RECORD_TYPES:
        raise ValueError("Jenis record DNS tidak didukung.")

    try:
        alamat_ip = ipaddress.ip_address(target)
    except ValueError:
        query_name = _normalisasi_nama(target)
        query_type = record_type
    else:
        query_name = alamat_ip.reverse_pointer
        query_type = "PTR"

    deadline = Deadline(DOH_DEADLINE_SECONDS)
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=len(DOH_RESOLVERS)
    ) as executor:
        results = list(executor.map(
            lambda resolver: _lookup_resolver(
                resolver, query_name, query_type, deadline=deadline
            ),
            DOH_RESOLVERS,
        ))

    # Persentase dari kesamaan record dengan konsensus, bukan dari
    # jumlah NOERROR: NOERROR kosong/berbeda bukan berarti tersebar,
    # dan resolver gagal dipisah dari yang belum tersebar.
    ringkasan = ringkasan_propagasi(results, query_type)
    return {
        "target": target,
        "query_name": query_name,
        "record_type": query_type,
        "explanation": RECORD_DESCRIPTIONS[query_type],
        "results": results,
        "propagated": ringkasan["propagated"],
        "failed": ringkasan["failed"],
        "different": ringkasan["different"],
        "no_record": ringkasan["no_record"],
        "total": ringkasan["total"],
        "percentage": ringkasan["percentage"],
    }


def lookup_dns(target, record_type):
    global_result = lookup_dns_global(target, record_type)
    primary_result = pilih_resolver_utama(
        global_result["results"], global_result["record_type"]
    )
    return {
        "target": global_result["target"],
        "query_name": global_result["query_name"],
        "record_type": global_result["record_type"],
        "explanation": global_result["explanation"],
        "status": primary_result["status"],
        "records": primary_result["records"],
        "resolver": primary_result["resolver"],
        "global": global_result,
    }
