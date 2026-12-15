import base64
import httpx
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import urllib.parse

from python_socks import ProxyType
from python_socks.sync import Proxy as PySocksSyncProxy

from external_limits import Deadline, DeadlineExceeded
from tools.DNS.dns_lookup.service_dns import lookup_via_direct_doh


MAX_RESPONSE_BYTES = 64 * 1024
MAX_PROXY_IPS = 4
PROXY_DEADLINE_SECONDS = 20
MAX_CNAME_HOPS = 3
ALLOW_PRIVATE_PROXY_ENV = "NET_TOOL_ALLOW_PRIVATE_PROXY"


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _allow_private_proxy() -> bool:
    return os.getenv(ALLOW_PRIVATE_PROXY_ENV, "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def _resolve_proxy_hostname(host: str, deadline: Deadline):
    """Resolve A/AAAA hostname proxy lewat DoH direct, bukan DNS sistem.

    Ini menghindari fake-IP OpenClash. CNAME diikuti terbatas; setiap nama
    tujuan tetap di-query lewat DoH dan semua IP hasil akhirnya divalidasi
    oleh pemanggil sebelum dipakai untuk koneksi.
    """
    try:
        current = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as error:
        raise ValueError("Hostname proxy tidak valid.") from error

    seen_names = set()
    for _hop in range(MAX_CNAME_HOPS + 1):
        if current in seen_names:
            raise ValueError("Hostname proxy mempunyai rantai CNAME melingkar.")
        seen_names.add(current)

        addresses = []
        cname_target = None
        errors = []
        for record_type in ("A", "AAAA"):
            deadline.check()
            result = lookup_via_direct_doh(
                current, record_type, deadline=deadline
            )
            if not result.get("success"):
                errors.append(str(result.get("status", "query gagal")))
                continue
            for record in result.get("records", []):
                record_type_found = record.get("type")
                data = str(record.get("data", "")).strip()
                if record_type_found == record_type and data:
                    try:
                        address = ipaddress.ip_address(data.split("%", 1)[0])
                    except ValueError:
                        continue
                    if address not in addresses:
                        addresses.append(address)
                elif record_type_found == "CNAME" and data:
                    cname_target = data.rstrip(".")

        if addresses:
            return addresses
        if cname_target:
            try:
                current = (
                    cname_target.encode("idna").decode("ascii").lower().rstrip(".")
                )
            except UnicodeError as error:
                raise ValueError("Target CNAME hostname proxy tidak valid.") from error
            continue

        detail = errors[-1] if errors else "tidak ada record A/AAAA"
        raise ValueError(
            "Hostname proxy tidak bisa di-resolve lewat DoH direct: "
            f"{detail}"
        )

    raise ValueError("Rantai CNAME hostname proxy terlalu panjang.")


def _validate_proxy_host(
    host: str, port: int, deadline: Deadline | None = None
) -> tuple[str, ...]:
    """Blokir proxy non-global agar server publik tidak dipakai menjangkau LAN.

    Mode lokal dapat mengizinkan proxy private secara eksplisit lewat
    NET_TOOL_ALLOW_PRIVATE_PROXY=1. Hostname publik di-resolve lewat DoH
    direct agar tidak kena fake-IP OpenClash/DNS sistem.
    """
    if deadline is None:
        deadline = Deadline(PROXY_DEADLINE_SECONDS)
    try:
        alamat = ipaddress.ip_address(host)
    except ValueError:
        alamat = None

    if alamat is not None:
        if not alamat.is_global and not _allow_private_proxy():
            raise ValueError(
                "Proxy dengan alamat private, loopback, link-local, atau "
                "reserved diblokir demi keamanan."
            )
        return (str(alamat),)

    if (
        host.lower() == "localhost" or host.lower().endswith(".localhost")
    ) and not _allow_private_proxy():
        raise ValueError("Proxy localhost diblokir demi keamanan.")

    alamat_hasil = _resolve_proxy_hostname(host, deadline)
    if not alamat_hasil or (
        not _allow_private_proxy()
        and any(not alamat.is_global for alamat in alamat_hasil)
    ):
        raise ValueError(
            "Hostname proxy mengarah ke alamat private, loopback, link-local, "
            "atau reserved sehingga diblokir demi keamanan."
        )
    # IP hasil DoH inilah yang dipakai untuk koneksi. Hostname tidak
    # di-resolve ulang oleh HTTP client, sehingga DNS rebinding/TOCTOU
    # tidak bisa mengganti tujuan ke alamat private setelah validasi.
    return tuple(str(alamat) for alamat in alamat_hasil[:MAX_PROXY_IPS])

def _parse_proxy_address(
    proxy_url: str, proto: str, deadline: Deadline | None = None
) -> tuple[str, int, tuple[str, ...]]:
    alamat = proxy_url.strip()
    alamat = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", alamat)

    if alamat.startswith("["):
        akhir = alamat.find("]")
        if akhir == -1:
            raise ValueError("Format IP dan Port proxy tidak valid.")
        host = alamat[1:akhir]
        sisa = alamat[akhir + 1 :]
        if sisa:
            if not re.fullmatch(r":\d+", sisa):
                raise ValueError("Format IP dan Port proxy tidak valid.")
            port = int(sisa[1:])
        else:
            port = 1080 if proto.startswith("socks") else 8080
    else:
        cocok = re.fullmatch(r"([^:/@\s]+)(?::(\d+))?", alamat)
        if not cocok:
            raise ValueError("Format IP dan Port proxy tidak valid.")
        host = cocok.group(1)
        port = (
            int(cocok.group(2))
            if cocok.group(2)
            else (1080 if proto.startswith("socks") else 8080)
        )

    if not 1 <= port <= 65535:
        raise ValueError("Port proxy harus antara 1 dan 65535.")

    if not _is_ip_address(host) and not re.fullmatch(
        r"[A-Za-z0-9.-]+", host
    ):
        raise ValueError("Format hostname proxy tidak valid.")

    validated_ips = _validate_proxy_host(host, port, deadline=deadline)
    return host, port, validated_ips


def _host_for_url(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _display_proxy(proto: str, host: str, port: int) -> str:
    """Alamat proxy untuk ditampilkan, tanpa username/password."""
    return f"{proto}://{_host_for_url(host)}:{port}"


def _proxy_url_with_credentials(
    proto: str, host: str, port: int, username: str, password: str
) -> str:
    kredensial = ""
    if username:
        kredensial = urllib.parse.quote(username, safe="")
        if password:
            kredensial += ":" + urllib.parse.quote(password, safe="")
        kredensial += "@"
    return f"{proto}://{kredensial}{_host_for_url(host)}:{port}"


def _sanitize_error(error: Exception, username: str, password: str) -> str:
    pesan = str(error)
    for rahasia in (password, username):
        if rahasia:
            pesan = pesan.replace(rahasia, "***")
            pesan = pesan.replace(urllib.parse.quote(rahasia, safe=""), "***")
    return pesan


def _decode_chunked(body: bytes) -> bytes:
    # Decode Transfer-Encoding: chunked dari cdn-cgi/trace
    try:
        out = b""
        pos = 0
        while True:
            end = body.find(b"\r\n", pos)
            if end == -1:
                break
            size_str = body[pos:end].decode().strip().split(";")[0]
            size = int(size_str, 16)
            if size == 0:
                break
            start = end + 2
            out += body[start : start + size]
            pos = start + size + 2
        return out if out else body
    except Exception:
        return body


def _recv_limited(sock, deadline: Deadline | None = None) -> bytes:
    data = bytearray()
    while True:
        if deadline is not None:
            sock.settimeout(deadline.timeout(10))
        chunk = sock.recv(min(4096, MAX_RESPONSE_BYTES + 1 - len(data)))
        if not chunk:
            return bytes(data)
        data.extend(chunk)
        if len(data) > MAX_RESPONSE_BYTES:
            raise ValueError("Response dari proxy terlalu besar.")


def _read_http_headers(
    sock, deadline: Deadline | None = None
) -> tuple[int, bytes, bytes]:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        if deadline is not None:
            sock.settimeout(deadline.timeout(10))
        chunk = sock.recv(4096)
        if not chunk:
            break
        data.extend(chunk)
        if len(data) > MAX_RESPONSE_BYTES:
            raise ValueError("Response dari proxy terlalu besar.")
    headers, _, rest = bytes(data).partition(b"\r\n\r\n")
    status_line = headers.splitlines()[0].decode("utf-8", "ignore") if headers else ""
    parts = status_line.split()
    status_code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 500
    return status_code, headers, rest


def _fetch_via_http_proxy(
    target_url: str,
    proto: str,
    connect_host: str,
    port: int,
    username: str,
    password: str,
    proxy_hostname: str,
    deadline: Deadline | None = None,
) -> tuple[int, str]:
    """CONNECT lewat IP proxy tervalidasi; hostname tidak di-resolve ulang."""
    parsed_target = urllib.parse.urlparse(target_url)
    target_host = parsed_target.hostname
    target_port = parsed_target.port or (443 if parsed_target.scheme == "https" else 80)
    path = parsed_target.path or "/"
    if parsed_target.query:
        path += "?" + parsed_target.query

    raw_sock = socket.create_connection(
        (connect_host, port),
        timeout=deadline.timeout(10) if deadline is not None else 10,
    )
    sock = raw_sock
    try:
        sock.settimeout(deadline.timeout(10) if deadline is not None else 10)
        if proto == "https":
            context = ssl.create_default_context()
            sock = context.wrap_socket(sock, server_hostname=proxy_hostname)
            sock.settimeout(deadline.timeout(10) if deadline is not None else 10)

        authority = f"{_host_for_url(target_host)}:{target_port}"
        headers = [
            f"CONNECT {authority} HTTP/1.1",
            f"Host: {authority}",
            "Proxy-Connection: close",
            "User-Agent: python-net-tool",
        ]
        if username:
            token = base64.b64encode(
                f"{username}:{password}".encode("utf-8")
            ).decode("ascii")
            headers.append(f"Proxy-Authorization: Basic {token}")
        sock.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("utf-8"))

        status_code, _, rest = _read_http_headers(sock, deadline=deadline)
        if status_code != 200:
            return status_code, rest.decode("utf-8", "ignore")

        if parsed_target.scheme == "https":
            context = ssl.create_default_context()
            sock = context.wrap_socket(sock, server_hostname=target_host)
            sock.settimeout(deadline.timeout(10) if deadline is not None else 10)

        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {target_host}\r\n"
            "Connection: close\r\n"
            "User-Agent: python-net-tool\r\n\r\n"
        )
        sock.sendall(request.encode("utf-8"))
        response_data = _recv_limited(sock, deadline=deadline)
    finally:
        try:
            sock.close()
        except Exception:
            pass

    headers_part, _, raw_body = response_data.partition(b"\r\n\r\n")
    if b"transfer-encoding: chunked" in headers_part.lower():
        raw_body = _decode_chunked(raw_body)
    status_line = headers_part.splitlines()[0].decode("utf-8", "ignore") if headers_part else ""
    parts = status_line.split()
    status_code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 500
    return status_code, raw_body.decode("utf-8", "ignore")


def _fetch_via_socks5_proxy(
    target_url: str, proxy_url: str, deadline: Deadline | None = None
) -> tuple[int, str]:
    with httpx.stream(
        "GET",
        target_url,
        proxy=proxy_url,
        trust_env=False,
        follow_redirects=True,
        timeout=deadline.timeout(10) if deadline is not None else 10.0,
    ) as response:
        body = bytearray()
        for chunk in response.iter_bytes():
            if deadline is not None:
                deadline.check()
            body.extend(chunk)
            if len(body) > MAX_RESPONSE_BYTES:
                raise ValueError("Response dari proxy terlalu besar.")
        return response.status_code, body.decode("utf-8", errors="ignore")


def _validated_exit_ip(body_text: str) -> str | None:
    """Ambil exit IP hanya bila body trace/JSON benar-benar memuat IP valid.

    HTTP 200 saja tidak membuktikan proxy bekerja: captive portal, halaman
    intercept, atau proxy rusak juga bisa membalas 200 dengan HTML. Target
    bawaan adalah Cloudflare trace (baris ``ip=...``); format JSON httpbin
    (``{"origin": ...}``) tetap diterima untuk target lama.
    """
    kandidat = None
    try:
        data = json.loads(body_text)
    except (json.JSONDecodeError, TypeError):
        data = None
    if isinstance(data, dict) and data.get("origin"):
        # origin httpbin bisa berupa daftar "client, proxy"; yang pertama
        # adalah IP klien yang terlihat server.
        kandidat = str(data["origin"]).split(",", 1)[0].strip()
    else:
        for line in body_text.splitlines():
            if line.strip().startswith("ip="):
                kandidat = line.strip().split("=", 1)[1].strip()
                break
    if not kandidat:
        return None
    try:
        return str(ipaddress.ip_address(kandidat))
    except ValueError:
        return None


def _detected_ip(body_text: str) -> str:
    return _validated_exit_ip(body_text) or "Tidak bisa membaca IP"


def _status_detail(status_code: int, username: str) -> str:
    if status_code == 407:
        if username:
            return (
                "HTTP 407 Proxy Authentication Required: proxy menolak "
                "autentikasi; kemungkinan username/password salah atau "
                "sudah tidak berlaku. Periksa kembali kredensial proxy."
            )
        return (
            "HTTP 407 Proxy Authentication Required: proxy mewajibkan "
            "autentikasi; isi username/password yang benar (kemungkinan "
            "kredensial memang diperlukan atau yang tersimpan salah)."
        )
    if status_code == 502:
        return (
            "HTTP 502 Bad Gateway: proxy merespons, tetapi gagal "
            "meneruskan koneksi ke target (upstream proxy bermasalah)."
        )
    return f"HTTP Status Code: {status_code}"


def _cek_proxy_once(
    proto,
    proxy_hostname,
    connect_host,
    port,
    username,
    password,
    effective_target,
    deadline=None,
):
    if proto == "socks4":
        p_proxy = PySocksSyncProxy(
            proxy_type=ProxyType.SOCKS4, host=connect_host, port=port
        )
        parsed_target = urllib.parse.urlparse(effective_target)
        target_host = parsed_target.hostname
        target_port = parsed_target.port or (
            443 if parsed_target.scheme == "https" else 80
        )
        path = parsed_target.path or "/"
        if parsed_target.query:
            path += "?" + parsed_target.query

        raw_sock = p_proxy.connect(
            dest_host=target_host,
            dest_port=target_port,
            timeout=deadline.timeout(10) if deadline is not None else 10,
        )
        raw_sock.settimeout(deadline.timeout(10) if deadline is not None else 10)
        sock = None
        try:
            if parsed_target.scheme == "https":
                context = ssl.create_default_context()
                sock = context.wrap_socket(raw_sock, server_hostname=target_host)
            else:
                sock = raw_sock
            sock.settimeout(deadline.timeout(10) if deadline is not None else 10)
            request_line = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {target_host}\r\n"
                "Connection: close\r\n"
                "User-Agent: python-net-tool\r\n\r\n"
            )
            sock.sendall(request_line.encode("utf-8"))
            response_data = _recv_limited(sock, deadline=deadline)
        finally:
            try:
                if sock:
                    sock.close()
                elif raw_sock:
                    raw_sock.close()
            except Exception:
                pass

        headers_part, _, raw_body = response_data.partition(b"\r\n\r\n")
        if b"transfer-encoding: chunked" in headers_part.lower():
            raw_body = _decode_chunked(raw_body)
        status_line = (
            headers_part.splitlines()[0].decode("utf-8", "ignore")
            if headers_part
            else ""
        )
        parts = status_line.split()
        status_code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 500
        return status_code, raw_body.decode("utf-8", "ignore")

    if proto == "socks5":
        proxy_string = _proxy_url_with_credentials(
            proto, connect_host, port, username, password
        )
        return _fetch_via_socks5_proxy(effective_target, proxy_string, deadline=deadline)

    return _fetch_via_http_proxy(
        effective_target,
        proto,
        connect_host,
        port,
        username,
        password,
        proxy_hostname,
        deadline=deadline,
    )


def cek_proxy(
    proxy_url: str,
    proto: str = "http",
    username: str = "",
    password: str = "",
    target_url: str = "https://httpbin.org/ip",
) -> dict:
    if not proxy_url.strip():
        raise ValueError("Masukkan alamat proxy yang valid.")

    proto = proto.lower().strip()
    if proto not in ("http", "https", "socks4", "socks5"):
        proto = "http"

    if password and not username:
        raise ValueError("Username proxy wajib diisi jika memakai password.")
    if proto == "socks4" and (username or password):
        raise ValueError("SOCKS4 di tool ini tidak mendukung username/password.")

    deadline = Deadline(PROXY_DEADLINE_SECONDS)
    # Latensi dihitung sejak resolusi/validasi hostname proxy (DoH), bukan
    # hanya sejak koneksi, agar angka yang tampil adalah waktu total cek.
    start = time.perf_counter()
    p_host, p_port, validated_ips = _parse_proxy_address(
        proxy_url, proto, deadline=deadline
    )
    display_proxy = _display_proxy(proto, p_host, p_port)

    effective_target = target_url
    if target_url == "https://httpbin.org/ip":
        # Target IP literal menghindari resolusi hostname target lokal.
        effective_target = "https://1.1.1.1/cdn-cgi/trace"

    last_error = None
    last_failure = None
    for connect_host in validated_ips:
        try:
            status_code, body_text = _cek_proxy_once(
                proto,
                p_host,
                connect_host,
                p_port,
                username,
                password,
                effective_target,
                deadline=deadline,
            )
        except Exception as error:
            last_error = error
            continue

        elapsed = round((time.perf_counter() - start) * 1000, 1)
        if status_code == 200:
            exit_ip = _validated_exit_ip(body_text)
            if exit_ip is not None:
                detail = (
                    "Koneksi SOCKS4 berhasil via python-socks."
                    if proto == "socks4"
                    else "Koneksi berhasil dan proxy merespons dengan baik."
                )
                return {
                    "status": "Aktif",
                    "proxy": display_proxy,
                    "detected_ip": exit_ip,
                    "latency_ms": elapsed,
                    "detail": detail,
                }
            # 200 tanpa exit IP valid bukan bukti proxy aktif (mis. halaman
            # intercept/captive portal). Coba IP tervalidasi berikutnya.
            last_failure = {
                "status": "Gagal",
                "proxy": display_proxy,
                "detected_ip": "-",
                "latency_ms": elapsed,
                "detail": (
                    "Proxy membalas HTTP 200, tetapi body trace tidak "
                    "memuat exit IP yang valid, jadi proxy belum terbukti "
                    "aktif (kemungkinan halaman intercept/captive portal "
                    "atau respons proxy rusak)."
                ),
            }
            continue
        last_failure = {
            "status": "Gagal",
            "proxy": display_proxy,
            "detected_ip": "-",
            "latency_ms": elapsed,
            "detail": _status_detail(status_code, username),
        }
        # 407/502 bisa khas satu IP hasil resolusi (node berbeda di
        # belakang hostname); coba IP tervalidasi berikutnya sebelum gagal.
        if status_code in (407, 502):
            continue
        return last_failure

    if last_failure is not None:
        last_failure["latency_ms"] = round(
            (time.perf_counter() - start) * 1000, 1
        )
        return last_failure

    return {
        "status": "Gagal",
        "proxy": display_proxy,
        "detected_ip": "-",
        "latency_ms": round((time.perf_counter() - start) * 1000, 1),
        "detail": f"Error: {_sanitize_error(last_error, username, password)}",
    }
