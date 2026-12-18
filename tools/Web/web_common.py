"""Fondasi aman bersama untuk tool kategori Web.

Hostname target selalu di-resolve lewat DoH direct yang sudah dipakai
NET-TOOL, bukan DNS sistem, agar tidak terkontaminasi fake-IP OpenClash.
Semua IP hasil resolusi divalidasi sebagai unicast global sebelum
koneksi dibuka, lalu socket hanya terhubung ke IP tervalidasi itu.
Hostname asli tetap dipakai untuk SNI, verifikasi sertifikat, dan Host,
sehingga tidak ada resolve ulang yang membuka celah DNS rebinding.
"""

import ipaddress
import re
import socket
import ssl
import urllib.parse

from external_limits import Deadline, DeadlineExceeded
from tools.DNS.dns_lookup.service_dns import lookup_via_direct_doh
from tools.IP.classification import is_public_global


MAX_INPUT_LENGTH = 2048
MAX_CNAME_HOPS = 5
MAX_RESOLVED_IPS = 64
MAX_CONNECTION_ATTEMPTS = 4
CONNECT_TIMEOUT_SECONDS = 5
WEB_DEADLINE_SECONDS = 20

_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")


class WebTargetError(ValueError):
    """Input/respons target web tidak aman atau tidak dapat dipakai."""


def _clean_input(raw, label):
    if raw is None:
        raise WebTargetError(f"Masukkan {label}.")
    value = str(raw).strip()
    if not value:
        raise WebTargetError(f"Masukkan {label}.")
    if len(value) > MAX_INPUT_LENGTH:
        raise WebTargetError(
            f"Input terlalu panjang (maksimal {MAX_INPUT_LENGTH} karakter)."
        )
    if any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise WebTargetError("Input tidak boleh mengandung spasi atau karakter kontrol.")
    if "\\" in value:
        raise WebTargetError("Input tidak boleh mengandung backslash.")
    return value


def normalize_host(raw_host):
    """Normalisasi hostname ke punycode atau IP literal kanonis."""
    host = str(raw_host or "").strip().rstrip(".")
    if not host:
        raise WebTargetError("Hostname target tidak boleh kosong.")
    if "%" in host:
        raise WebTargetError("Zone ID pada alamat IP tidak didukung.")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass

    try:
        ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as error:
        raise WebTargetError("Hostname target tidak valid.") from error
    labels = ascii_host.split(".")
    if (
        len(ascii_host) > 253
        or len(labels) < 2
        or any(not _HOST_LABEL_RE.fullmatch(label) for label in labels)
        or labels[-1].isdigit()
    ):
        raise WebTargetError(
            "Hostname harus berupa domain publik lengkap, misalnya contoh.com."
        )
    if ascii_host == "localhost" or ascii_host.endswith(
        (".localhost", ".local", ".internal", ".home", ".lan")
    ):
        raise WebTargetError("Hostname lokal/internal diblokir demi keamanan.")
    return ascii_host


def host_display(host):
    """Tampilan hostname: Unicode bila punycode, IP apa adanya."""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        try:
            return host.encode("ascii").decode("idna")
        except UnicodeError:
            return host


def host_for_authority(host):
    return f"[{host}]" if ":" in host else host


def _split_host_port(authority):
    """Pisah host[:port] tanpa kredensial/path untuk input non-URL."""
    if "@" in authority:
        raise WebTargetError("Kredensial pada URL/host tidak diizinkan.")
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            raise WebTargetError("Format alamat IPv6 tidak valid.")
        host = authority[1:end]
        rest = authority[end + 1 :]
        if not rest:
            return host, None
        if not re.fullmatch(r":\d+", rest):
            raise WebTargetError("Format host dan port tidak valid.")
        return host, int(rest[1:])
    # IPv6 telanjang mempunyai banyak titik dua dan tidak membawa port.
    try:
        ipaddress.IPv6Address(authority)
        return authority, None
    except ValueError:
        pass
    if authority.count(":") > 1:
        raise WebTargetError("Format host dan port tidak valid.")
    if ":" in authority:
        host, port_text = authority.rsplit(":", 1)
        if not port_text.isdigit():
            raise WebTargetError("Port target tidak valid.")
        return host, int(port_text)
    return authority, None


def _parse_url_parts(value, *, default_scheme=None):
    scheme_match = _SCHEME_RE.match(value)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        candidate = value
    elif value.startswith("//"):
        raise WebTargetError("URL harus diawali http:// atau https://.")
    elif default_scheme:
        scheme = default_scheme
        candidate = f"{scheme}://{value}"
    else:
        return None

    if scheme not in {"http", "https"}:
        raise WebTargetError("Hanya URL http:// dan https:// yang diizinkan.")
    try:
        parts = urllib.parse.urlsplit(candidate)
        port = parts.port
    except ValueError as error:
        raise WebTargetError("Format URL target tidak valid.") from error
    if parts.username is not None or parts.password is not None:
        raise WebTargetError("Kredensial pada URL tidak diizinkan.")
    if not parts.hostname:
        raise WebTargetError("Hostname target tidak boleh kosong.")
    return scheme, parts, port


def parse_ssl_target(raw):
    """Parse domain, host:443, atau URL https menjadi target port 443."""
    value = _clean_input(raw, "domain atau URL https")
    parsed = _parse_url_parts(value)
    if parsed is not None:
        scheme, parts, port = parsed
        if scheme != "https":
            raise WebTargetError(
                "SSL Certificate Checker hanya menerima URL https://."
            )
        host = normalize_host(parts.hostname)
    else:
        authority = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        raw_host, port = _split_host_port(authority)
        host = normalize_host(raw_host)
    if port is not None and port != 443:
        raise WebTargetError(
            "SSL Certificate Checker hanya memeriksa port standar 443."
        )
    return {"host": host, "host_display": host_display(host), "port": 443}


def parse_host_target(raw):
    """Parse hostname/IP/URL menjadi host dan port eksplisit bila ada.

    Path/query/fragment URL dibuang. Port pada URL atau bentuk host:port
    dikembalikan agar pemanggil dapat memasukkannya ke daftar port yang
    diperiksa; fungsi ini tidak membatasi port ke standar HTTP/HTTPS.
    """
    value = _clean_input(raw, "hostname, IP publik, atau URL")
    parsed = _parse_url_parts(value)
    if parsed is not None:
        _scheme, parts, port = parsed
        host = normalize_host(parts.hostname)
    else:
        authority = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        raw_host, port = _split_host_port(authority)
        host = normalize_host(raw_host)
    if port is not None and not 1 <= port <= 65535:
        raise WebTargetError("Port target harus antara 1 dan 65535.")
    return {
        "host": host,
        "host_display": host_display(host),
        "explicit_port": port,
    }


def _validate_percent_encoding(value, label):
    if _PERCENT_RE.search(value):
        raise WebTargetError(f"Percent-encoding pada {label} URL tidak valid.")


def parse_http_url(raw, *, default_scheme="https"):
    """Parse URL/domain untuk HTTP Header Checker.

    Path dan query dipertahankan, fragment dibuang, port hanya standar
    untuk skemanya, dan kredensial ditolak.
    """
    value = _clean_input(raw, "URL atau domain")
    scheme, parts, port = _parse_url_parts(
        value, default_scheme=default_scheme
    )
    standard_port = 443 if scheme == "https" else 80
    if port is not None and port != standard_port:
        raise WebTargetError(
            "HTTP Header Checker hanya memeriksa port standar "
            "80 untuk http dan 443 untuk https."
        )
    host = normalize_host(parts.hostname)
    path = parts.path or "/"
    query = parts.query
    _validate_percent_encoding(path, "path")
    _validate_percent_encoding(query, "query")
    encoded_path = urllib.parse.quote(
        path, safe="/%:@!$&'()*+,;=~._-"
    )
    encoded_query = urllib.parse.quote(
        query, safe="/%:@!$&'()*+,;=~._-?"
    )
    request_target = encoded_path
    if encoded_query:
        request_target += f"?{encoded_query}"
    canonical = f"{scheme}://{host_for_authority(host)}{request_target}"
    return {
        "scheme": scheme,
        "host": host,
        "host_display": host_display(host),
        "port": standard_port,
        "path": encoded_path,
        "query": encoded_query,
        "request_target": request_target,
        "url": canonical,
    }


def _record_owner(record):
    return str(record.get("name", "")).strip().lower().rstrip(".")


def _resolve_hostname_via_doh(host, deadline, lookup):
    current = host
    seen = set()
    for _hop in range(MAX_CNAME_HOPS + 1):
        if current in seen:
            raise WebTargetError("Rantai CNAME target melingkar.")
        seen.add(current)
        cname_by_owner = {}
        addresses_by_owner = {}
        errors = []
        successes = 0
        for record_type in ("A", "AAAA"):
            deadline.check()
            result = lookup(current, record_type, deadline=deadline)
            if not result.get("success"):
                errors.append(str(result.get("status", "query gagal")))
                continue
            successes += 1
            for record in result.get("records", []):
                owner = _record_owner(record)
                found_type = str(record.get("type", "")).upper()
                data = str(record.get("data", "")).strip()
                if not owner or not data:
                    continue
                if found_type == "CNAME":
                    try:
                        target = normalize_host(data)
                    except WebTargetError as error:
                        raise WebTargetError(
                            "Target CNAME hostname tidak valid."
                        ) from error
                    try:
                        ipaddress.ip_address(target)
                    except ValueError:
                        pass
                    else:
                        raise WebTargetError(
                            "Target CNAME hostname tidak valid."
                        )
                    previous = cname_by_owner.setdefault(owner, target)
                    if previous != target:
                        raise WebTargetError(
                            "Jawaban DNS target mempunyai CNAME yang bertentangan."
                        )
                elif found_type in {"A", "AAAA"}:
                    try:
                        address = ipaddress.ip_address(data.split("%", 1)[0])
                    except ValueError:
                        continue
                    if (found_type == "A") != (address.version == 4):
                        continue
                    addresses_by_owner.setdefault(owner, [])
                    if address not in addresses_by_owner[owner]:
                        addresses_by_owner[owner].append(address)

        if successes == 0:
            detail = errors[-1] if errors else "query gagal"
            raise WebTargetError(
                "Hostname target tidak bisa di-resolve lewat DoH direct: "
                f"{detail}"
            )

        terminal = current
        chain_seen = {current}
        while terminal in cname_by_owner:
            terminal = cname_by_owner[terminal]
            if terminal in chain_seen:
                raise WebTargetError("Rantai CNAME target melingkar.")
            chain_seen.add(terminal)
            if len(chain_seen) > MAX_CNAME_HOPS + 1:
                raise WebTargetError("Rantai CNAME target terlalu panjang.")

        addresses = addresses_by_owner.get(terminal, [])
        if addresses:
            return addresses
        if terminal != current:
            current = terminal
            continue
        raise WebTargetError(
            "Hostname target tidak mempunyai record A/AAAA publik."
        )
    raise WebTargetError("Rantai CNAME target terlalu panjang.")


def resolve_public_ips(host, deadline, *, lookup=lookup_via_direct_doh):
    """Resolve dan validasi semua IP; hasil campuran non-global diblokir."""
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        addresses = _resolve_hostname_via_doh(host, deadline, lookup)
    else:
        addresses = [literal]

    if not addresses:
        raise WebTargetError("Target tidak mempunyai alamat IP.")
    if len(addresses) > MAX_RESOLVED_IPS:
        raise WebTargetError("Target mempunyai terlalu banyak alamat IP.")
    if any(not is_public_global(address) for address in addresses):
        raise WebTargetError(
            "Target mengarah ke alamat private, loopback, link-local, "
            "reserved, multicast, atau non-global sehingga diblokir "
            "demi keamanan."
        )
    # IPv4 dicoba dulu agar perilaku deterministik; semua IP tetap sudah
    # divalidasi, termasuk yang tidak akhirnya dipakai.
    ordered = sorted(
        dict.fromkeys(addresses),
        key=lambda address: (address.version, int(address)),
    )
    return tuple(str(address) for address in ordered)


def connect_pinned_ip(
    ip,
    port,
    deadline,
    *,
    socket_factory=socket.socket,
    timeout_seconds=CONNECT_TIMEOUT_SECONDS,
):
    """Buka TCP hanya ke IP tervalidasi, tanpa DNS/proxy sistem."""
    address = ipaddress.ip_address(ip)
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    sock = socket_factory(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(deadline.timeout(timeout_seconds))
        destination = (
            (ip, port, 0, 0) if address.version == 6 else (ip, port)
        )
        sock.connect(destination)
        sock.settimeout(deadline.timeout(timeout_seconds))
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def inspection_tls_context():
    """Konteks untuk mengambil sertifikat apa adanya, tanpa verifikasi."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["h2", "http/1.1"])
    return context


def verified_tls_context():
    """Konteks verifikasi normal seperti browser untuk HTTPS."""
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    return context


def wrap_tls(sock, host, deadline, context):
    sock.settimeout(deadline.timeout(CONNECT_TIMEOUT_SECONDS))
    wrapped = context.wrap_socket(sock, server_hostname=host)
    wrapped.settimeout(deadline.timeout(CONNECT_TIMEOUT_SECONDS))
    return wrapped


def friendly_network_error(error, *, tls=False):
    """Pesan ringkas tanpa exception mentah atau detail internal."""
    if isinstance(error, DeadlineExceeded):
        return "Batas waktu pemeriksaan habis."
    if isinstance(error, ssl.SSLCertVerificationError):
        return "Sertifikat TLS tidak lolos verifikasi."
    if isinstance(error, ssl.SSLError):
        return "Handshake TLS gagal atau konfigurasi TLS server tidak didukung."
    if isinstance(error, (TimeoutError, socket.timeout)):
        return "Koneksi ke target timeout."
    if isinstance(error, ConnectionRefusedError):
        return "Koneksi ke target ditolak."
    if isinstance(error, ConnectionResetError):
        return "Koneksi ke target diputus server."
    if isinstance(error, OSError):
        return "Koneksi ke target gagal."
    if tls:
        return "Pemeriksaan TLS gagal."
    return "Pemeriksaan target gagal."
