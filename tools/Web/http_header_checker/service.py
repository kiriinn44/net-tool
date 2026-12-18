"""HTTP Header Checker: GET HTTP/1.1 dan baca header saja.

Redirect diikuti manual agar setiap hop di-resolve lewat DoH direct,
divalidasi IP publiknya, dan dibatasi port standar sebelum koneksi
dibuka. Body tidak diunduh: koneksi ditutup sesudah header lengkap.
"""

import re
import socket
import ssl
import time
import urllib.parse
from http import HTTPStatus

from external_limits import Deadline, DeadlineExceeded
from tools.Web.web_common import (
    MAX_CONNECTION_ATTEMPTS,
    WEB_DEADLINE_SECONDS,
    WebTargetError,
    connect_pinned_ip,
    friendly_network_error,
    host_for_authority,
    parse_http_url,
    resolve_public_ips,
    verified_tls_context,
    wrap_tls,
)


MAX_HEADER_BYTES = 64 * 1024
MAX_HEADER_COUNT = 200
MAX_HEADER_VALUE_LENGTH = 8192
MAX_REDIRECTS = 5
MAX_INTERIM_RESPONSES = 3
READ_TIMEOUT_SECONDS = 5
USER_AGENT = "NET-TOOL/1.0 (+https://github.com/kiriinn44/net-tool)"

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_SAFE_COOKIE_ATTRS = {
    "path",
    "domain",
    "expires",
    "max-age",
    "secure",
    "httponly",
    "samesite",
    "partitioned",
}


def mask_set_cookie(value):
    """Tampilkan nama + atribut keamanan cookie, bukan nilainya."""
    parts = [part.strip() for part in str(value).split(";")]
    if not parts or "=" not in parts[0]:
        return "***"
    name = parts[0].split("=", 1)[0].strip() or "cookie"
    shown = [f"{name}=***"]
    for part in parts[1:]:
        if not part:
            continue
        attr_name, separator, attr_value = part.partition("=")
        attr_name = attr_name.strip()
        if attr_name.lower() not in _SAFE_COOKIE_ATTRS:
            shown.append(attr_name)
        elif separator:
            shown.append(f"{attr_name}={attr_value.strip()}")
        else:
            shown.append(attr_name)
    return "; ".join(shown)


def _display_headers(headers):
    shown = []
    for name, value in headers:
        shown.append({
            "name": name,
            "value": mask_set_cookie(value)
            if name.lower() == "set-cookie"
            else value,
        })
    return shown


def _header_values(headers, name):
    wanted = name.lower()
    return [value for key, value in headers if key.lower() == wanted]


def _first_header(headers, name):
    values = _header_values(headers, name)
    return values[0] if values else None


def parse_cookie_flags(headers):
    cookies = []
    for raw in _header_values(headers, "set-cookie"):
        parts = [part.strip() for part in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs = {}
        flags = set()
        for part in parts[1:]:
            attr_name, separator, attr_value = part.partition("=")
            attr_name = attr_name.strip().lower()
            if not attr_name:
                continue
            flags.add(attr_name)
            if separator:
                attrs[attr_name] = attr_value.strip()
        cookies.append({
            "name": name,
            "secure": "secure" in flags,
            "httponly": "httponly" in flags,
            "samesite": attrs.get("samesite"),
            "path": attrs.get("path"),
            "domain": attrs.get("domain"),
            "expires": attrs.get("expires"),
            "max_age": attrs.get("max-age"),
            "display": mask_set_cookie(raw),
        })
    return cookies


def security_summary(scheme, headers):
    """Ringkasan jujur Ada/Tidak ada/Perlu dicek, tanpa skor huruf."""
    summary = []

    hsts = _first_header(headers, "strict-transport-security")
    if scheme != "https":
        summary.append({
            "name": "HSTS",
            "status": "Perlu dicek" if hsts else "Tidak ada",
            "detail": "HSTS hanya bermakna pada respons HTTPS.",
            "value": hsts,
        })
    elif hsts:
        match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        max_age = int(match.group(1)) if match else None
        summary.append({
            "name": "HSTS",
            "status": "Ada" if max_age else "Perlu dicek",
            "detail": (
                f"max-age {max_age} detik."
                if max_age
                else "Header ada, tetapi max-age tidak terbaca/bernilai 0."
            ),
            "value": hsts,
        })
    else:
        summary.append({
            "name": "HSTS",
            "status": "Tidak ada",
            "detail": "Browser tidak dipaksa memakai HTTPS oleh header ini.",
            "value": None,
        })

    csp = _first_header(headers, "content-security-policy")
    csp_report_only = _first_header(
        headers, "content-security-policy-report-only"
    )
    if csp:
        summary.append({
            "name": "Content-Security-Policy",
            "status": "Ada",
            "detail": "CSP enforcing terpasang; isi kebijakannya tetap perlu ditinjau.",
            "value": csp,
        })
    elif csp_report_only:
        summary.append({
            "name": "Content-Security-Policy",
            "status": "Perlu dicek",
            "detail": "Hanya CSP report-only; pelanggaran dilaporkan, tidak diblokir.",
            "value": csp_report_only,
        })
    else:
        summary.append({
            "name": "Content-Security-Policy",
            "status": "Tidak ada",
            "detail": "Tidak ada CSP pada respons ini.",
            "value": None,
        })

    xcto = _first_header(headers, "x-content-type-options")
    summary.append({
        "name": "X-Content-Type-Options",
        "status": "Ada" if xcto and xcto.strip().lower() == "nosniff"
        else ("Perlu dicek" if xcto else "Tidak ada"),
        "detail": "Nilai yang diharapkan: nosniff.",
        "value": xcto,
    })

    xfo = _first_header(headers, "x-frame-options")
    frame_ancestors = bool(
        csp and re.search(r"(?:^|;)\s*frame-ancestors\b", csp, re.I)
    )
    if frame_ancestors or (xfo and xfo.strip().upper() in {"DENY", "SAMEORIGIN"}):
        frame_status = "Ada"
        frame_detail = "Framing dibatasi oleh CSP frame-ancestors dan/atau X-Frame-Options."
    elif xfo:
        frame_status = "Perlu dicek"
        frame_detail = "Nilai X-Frame-Options tidak standar/ketinggalan zaman."
    else:
        frame_status = "Tidak ada"
        frame_detail = "Tidak ada X-Frame-Options maupun CSP frame-ancestors."
    summary.append({
        "name": "Perlindungan frame",
        "status": frame_status,
        "detail": frame_detail,
        "value": xfo,
    })

    referrer = _first_header(headers, "referrer-policy")
    summary.append({
        "name": "Referrer-Policy",
        "status": "Perlu dicek"
        if referrer and referrer.strip().lower() == "unsafe-url"
        else ("Ada" if referrer else "Tidak ada"),
        "detail": "Mengatur informasi URL asal yang dikirim ke situs lain.",
        "value": referrer,
    })

    permissions = _first_header(headers, "permissions-policy")
    summary.append({
        "name": "Permissions-Policy",
        "status": "Ada" if permissions else "Tidak ada",
        "detail": "Mengatur fitur browser seperti kamera, mikrofon, dan lokasi.",
        "value": permissions,
    })

    cookies = parse_cookie_flags(headers)
    if not cookies:
        cookie_status = "Tidak ada"
        cookie_detail = "Respons tidak memasang cookie."
    else:
        concerns = []
        if scheme == "https" and any(not cookie["secure"] for cookie in cookies):
            concerns.append("ada cookie tanpa Secure")
        if any(not cookie["httponly"] for cookie in cookies):
            concerns.append("ada cookie tanpa HttpOnly")
        if any(not cookie["samesite"] for cookie in cookies):
            concerns.append("ada cookie tanpa SameSite")
        cookie_status = "Perlu dicek" if concerns else "Ada"
        cookie_detail = (
            "; ".join(concerns) + "."
            if concerns
            else "Semua cookie mempunyai Secure, HttpOnly, dan SameSite."
        )
    summary.append({
        "name": "Cookie flags",
        "status": cookie_status,
        "detail": cookie_detail,
        "value": f"{len(cookies)} cookie" if cookies else None,
    })

    disclosures = []
    for name in ("server", "x-powered-by"):
        for value in _header_values(headers, name):
            disclosures.append(f"{name}: {value}")
    has_version = any(re.search(r"\d+\.\d+", item) for item in disclosures)
    summary.append({
        "name": "Info server",
        "status": "Perlu dicek" if has_version else "Ada" if disclosures else "Tidak ada",
        "detail": (
            "Header membuka nama/versi teknologi; ini info recon, "
            "bukan bukti celah keamanan."
            if disclosures
            else "Tidak ada header Server/X-Powered-By."
        ),
        "value": "; ".join(disclosures) if disclosures else None,
    })
    return summary


def parse_header_block(block):
    """Parse satu blok header HTTP/1.x dengan batas ketat."""
    if len(block) > MAX_HEADER_BYTES:
        raise WebTargetError("Header respons terlalu besar.")
    text = block.decode("iso-8859-1")
    lines = text.splitlines()
    if not lines or not lines[0]:
        raise WebTargetError("Server tidak mengirim status HTTP yang valid.")
    match = re.fullmatch(
        r"HTTP/(1\.[01]) ([0-9]{3})(?: (.*))?", lines[0]
    )
    if not match:
        raise WebTargetError("Server tidak mengirim status HTTP yang valid.")
    protocol = f"HTTP/{match.group(1)}"
    status_code = int(match.group(2))
    if not 100 <= status_code <= 599:
        raise WebTargetError("Kode status HTTP target tidak valid.")
    reason = (match.group(3) or "").strip()
    if not reason:
        try:
            reason = HTTPStatus(status_code).phrase
        except ValueError:
            reason = ""

    headers = []
    for line in lines[1:]:
        if not line:
            continue
        if line[:1] in {" ", "\t"}:
            raise WebTargetError("Format header respons tidak valid.")
        name, separator, value = line.partition(":")
        name = name.strip()
        value = value.strip(" \t")
        if (
            not separator
            or not _HEADER_NAME_RE.fullmatch(name)
            or len(value) > MAX_HEADER_VALUE_LENGTH
            or any(ord(char) < 32 and char != "\t" for char in value)
        ):
            raise WebTargetError("Format header respons tidak valid.")
        headers.append((name, value))
        if len(headers) > MAX_HEADER_COUNT:
            raise WebTargetError("Jumlah header respons terlalu banyak.")
    return {
        "protocol": protocol,
        "status_code": status_code,
        "reason": reason,
        "headers": headers,
    }


def _read_header_block(sock, deadline, initial=b""):
    """Baca sampai akhir header; byte body yang ikut diterima dibuang."""
    data = bytearray(initial)
    while True:
        crlf_end = data.find(b"\r\n\r\n")
        lf_end = data.find(b"\n\n")
        candidates = []
        if crlf_end >= 0:
            candidates.append((crlf_end, 4))
        if lf_end >= 0:
            candidates.append((lf_end, 2))
        if candidates:
            end, terminator_length = min(candidates)
            if end + terminator_length > MAX_HEADER_BYTES:
                raise WebTargetError("Header respons terlalu besar.")
            return bytes(data[:end]), bytes(data[end + terminator_length :])
        if len(data) > MAX_HEADER_BYTES:
            raise WebTargetError("Header respons terlalu besar.")
        sock.settimeout(deadline.timeout(READ_TIMEOUT_SECONDS))
        try:
            chunk = sock.recv(8192)
        except DeadlineExceeded:
            raise
        except (TimeoutError, socket.timeout) as error:
            raise WebTargetError(
                "Batas waktu membaca header respons habis."
            ) from error
        if not chunk:
            raise WebTargetError(
                "Server menutup koneksi sebelum header lengkap diterima."
            )
        data.extend(chunk)


def _request_bytes(target):
    host = host_for_authority(target["host"])
    lines = [
        f"GET {target['request_target']} HTTP/1.1",
        f"Host: {host}",
        f"User-Agent: {USER_AGENT}",
        "Accept: */*",
        "Accept-Encoding: identity",
        "Connection: close",
        "",
        "",
    ]
    return "\r\n".join(lines).encode("ascii")


def _fetch_once(target, deadline, *, lookup, connect, wrap, context_factory):
    resolve_kwargs = {} if lookup is None else {"lookup": lookup}
    ips = resolve_public_ips(target["host"], deadline, **resolve_kwargs)
    last_error = None
    for ip in ips[:MAX_CONNECTION_ATTEMPTS]:
        started = time.monotonic()
        raw_sock = None
        sock = None
        try:
            raw_sock = connect(ip, target["port"], deadline)
            if target["scheme"] == "https":
                sock = wrap(
                    raw_sock,
                    target["host"],
                    deadline,
                    context_factory(),
                )
            else:
                sock = raw_sock
            sock.settimeout(deadline.timeout(READ_TIMEOUT_SECONDS))
            sock.sendall(_request_bytes(target))

            leftover = b""
            for _interim in range(MAX_INTERIM_RESPONSES + 1):
                block, leftover = _read_header_block(
                    sock, deadline, leftover
                )
                parsed = parse_header_block(block)
                if 100 <= parsed["status_code"] < 200 and parsed["status_code"] != 101:
                    continue
                break
            else:
                raise WebTargetError(
                    "Server mengirim terlalu banyak respons interim."
                )
            elapsed_ms = int((time.monotonic() - started) * 1000)
            return {
                **parsed,
                "url": target["url"],
                "connected_ip": ip,
                "resolved_ips": list(ips),
                "elapsed_ms": elapsed_ms,
                "headers_display": _display_headers(parsed["headers"]),
                "cookies": parse_cookie_flags(parsed["headers"]),
            }
        except DeadlineExceeded:
            raise WebTargetError("Batas waktu pemeriksaan habis.") from None
        except WebTargetError:
            raise
        except Exception as error:
            last_error = error
            deadline.check()
        finally:
            for item in (sock, raw_sock):
                if item is not None:
                    try:
                        item.close()
                    except Exception:
                        pass
    if isinstance(last_error, ssl.SSLCertVerificationError):
        raise WebTargetError(
            "Sertifikat TLS target tidak lolos verifikasi; periksa "
            "detailnya dengan SSL Certificate Checker."
        )
    raise WebTargetError(friendly_network_error(last_error))


def check_http_headers(
    raw_url,
    *,
    deadline=None,
    lookup=None,
    connect=connect_pinned_ip,
    wrap=wrap_tls,
    verified_context=verified_tls_context,
):
    """Periksa header dan ikuti maksimal lima redirect secara manual."""
    initial = parse_http_url(raw_url)
    if deadline is None:
        deadline = Deadline(WEB_DEADLINE_SECONDS)
    started = time.monotonic()
    current = initial
    visited = {current["url"]}
    hops = []
    final = None
    error = None

    while True:
        try:
            response = _fetch_once(
                current,
                deadline,
                lookup=lookup,
                connect=connect,
                wrap=wrap,
                context_factory=verified_context,
            )
        except WebTargetError as exc:
            if not hops:
                raise
            error = f"Redirect tidak diikuti: {exc}"
            break
        hops.append(response)
        final = response
        location = _first_header(response["headers"], "location")
        if response["status_code"] not in {301, 302, 303, 307, 308} or not location:
            break
        if len(hops) > MAX_REDIRECTS:
            error = (
                f"Redirect dihentikan setelah {MAX_REDIRECTS} hop; "
                "respons terakhir tetap ditampilkan."
            )
            break
        try:
            next_url = urllib.parse.urljoin(current["url"], location)
            next_target = parse_http_url(next_url)
        except WebTargetError as exc:
            error = f"Redirect tidak diikuti: {exc}"
            break
        if next_target["url"] in visited:
            error = "Redirect terdeteksi melingkar dan dihentikan."
            break
        visited.add(next_target["url"])
        current = next_target

    final_target = parse_http_url(final["url"])
    return {
        "initial_url": initial["url"],
        "final_url": final["url"],
        "scheme": final_target["scheme"],
        "host_display": final_target["host_display"],
        "hops": hops,
        "final": final,
        "redirect_count": max(0, len(hops) - 1),
        "security_summary": security_summary(
            final_target["scheme"], final["headers"]
        ),
        "total_elapsed_ms": int((time.monotonic() - started) * 1000),
        "error": error,
    }
