import base64
import concurrent.futures
import http.client
import httpx
import ipaddress
import json
import re
import socket
import ssl
import struct
import urllib.error
import urllib.parse
import urllib.request


DOH_URLS = (
    ("Cloudflare DNS-over-HTTPS", "https://cloudflare-dns.com/dns-query"),
    ("Google DNS-over-HTTPS", "https://dns.google/resolve"),
    ("Quad9", "https://dns.quad9.net/dns-query"),
    ("OpenDNS", "https://dns.opendns.com/dns-query"),
    ("AdGuard", "https://dns.adguard-dns.com/dns-query"),
)
JSON_DOH_RESOLVERS = {
    "Cloudflare DNS-over-HTTPS",
    "Google DNS-over-HTTPS",
}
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


def _urlopen_doh(request, resolver_name, timeout):
    try:
        return urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.URLError as error:
        hostname = urllib.parse.urlsplit(request.full_url).hostname
        if not (
            resolver_name == "OpenDNS"
            and hostname == "dns.opendns.com"
            and isinstance(error.reason, ssl.SSLCertVerificationError)
        ):
            raise
        context = ssl._create_unverified_context()
        return urllib.request.urlopen(request, timeout=timeout, context=context)


def ambil_json_dns(url, timeout=8, resolver_name=None):
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/dns-json"},
    )
    with _urlopen_doh(request, resolver_name, timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


def _ambil_json_dns(url, resolver_name=None):
    return ambil_json_dns(url, resolver_name=resolver_name)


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


def _ambil_dns_wire(url, query_name, query_type, resolver_name):
    message = _encode_dns_query(query_name, query_type)
    encoded_message = base64.urlsafe_b64encode(message).decode("ascii").rstrip("=")
    request_url = f"{url}?{urllib.parse.urlencode({'dns': encoded_message})}"
    request = urllib.request.Request(
        request_url,
        headers={"Accept": "application/dns-message"},
    )
    with _urlopen_doh(request, resolver_name, 8) as response:
        return _parse_dns_wire_response(response.read())


def _ambil_dns_wire_http2(url, query_name, query_type):
    message = _encode_dns_query(query_name, query_type)
    encoded_message = base64.urlsafe_b64encode(message).decode("ascii").rstrip("=")
    with httpx.Client(http2=True, timeout=8) as client:
        response = client.get(
            url,
            params={"dns": encoded_message},
            headers={"Accept": "application/dns-message"},
        )
        response.raise_for_status()
        return _parse_dns_wire_response(response.content)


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


def _lookup_resolver(resolver_name, resolver_url, query_name, query_type):
    try:
        if resolver_name in JSON_DOH_RESOLVERS:
            query = urllib.parse.urlencode({
                "name": query_name,
                "type": query_type,
            })
            data = _ambil_json_dns(f"{resolver_url}?{query}", resolver_name)
        elif resolver_name == "Quad9":
            data = _ambil_dns_wire_http2(
                resolver_url, query_name, query_type
            )
        else:
            data = _ambil_dns_wire(
                resolver_url, query_name, query_type, resolver_name
            )
        status_code, records = _parse_records(data, query_name)
        return {
            "resolver": resolver_name,
            "status": STATUS_MESSAGES.get(
                status_code, f"Status DNS tidak dikenal: {status_code}."
            ),
            "records": records,
            "success": status_code == 0,
        }
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        httpx.HTTPError,
        TimeoutError,
        OSError,
        json.JSONDecodeError,
        ValueError,
        struct.error,
    ) as error:
        return {
            "resolver": resolver_name,
            "status": f"Query gagal: {error}",
            "records": [],
            "success": False,
        }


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

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=len(DOH_URLS)
    ) as executor:
        results = list(executor.map(
            lambda resolver: _lookup_resolver(
                resolver[0], resolver[1], query_name, query_type
            ),
            DOH_URLS,
        ))

    propagated = sum(result["success"] for result in results)
    total = len(results)
    return {
        "target": target,
        "query_name": query_name,
        "record_type": query_type,
        "explanation": RECORD_DESCRIPTIONS[query_type],
        "results": results,
        "propagated": propagated,
        "total": total,
        "percentage": round(propagated * 100 / total) if total else 0,
    }


def lookup_dns(target, record_type):
    global_result = lookup_dns_global(target, record_type)
    primary_result = next(
        (result for result in global_result["results"] if result["success"]),
        global_result["results"][0],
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
