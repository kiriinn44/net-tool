import httpx
import re
import ipaddress
import time
import ssl
import urllib.parse
from python_socks.sync import Proxy as PySocksSyncProxy
from python_socks import ProxyType

def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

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
            out += body[start:start+size]
            pos = start + size + 2
        return out if out else body
    except Exception:
        return body

def cek_proxy(proxy_url: str, proto: str = "http", username: str = "", password: str = "", target_url: str = "https://httpbin.org/ip") -> dict:
    proxy_url = proxy_url.strip()
    if not proxy_url:
        raise ValueError("Masukkan alamat proxy yang valid.")

    proto = proto.lower().strip()
    if proto not in ("http", "https", "socks4", "socks5"):
        proto = "http"

    if re.match(r"^[a-zA-Z]+://", proxy_url):
        m = re.match(r"^[a-zA-Z]+://(.+)", proxy_url)
        if m:
            proxy_url = m.group(1)

    host_port_match = re.match(r"^([^:/]+)(?::(\d+))?", proxy_url)
    if not host_port_match:
        raise ValueError("Format IP dan Port proxy tidak valid.")

    p_host = host_port_match.group(1)
    p_port = int(host_port_match.group(2)) if host_port_match.group(2) else (1080 if proto.startswith("socks") else 8080)

    effective_target = target_url
    if _is_ip_address(p_host) and target_url == "https://httpbin.org/ip":
        effective_target = "https://1.1.1.1/cdn-cgi/trace"

    try:
        start = time.perf_counter()

        if proto == "socks4":
            # FIX 1 & 2: timeout + try/finally
            p_proxy = PySocksSyncProxy(proxy_type=ProxyType.SOCKS4, host=p_host, port=p_port)
            parsed_target = urllib.parse.urlparse(effective_target)
            target_host = parsed_target.hostname
            target_port = parsed_target.port or (443 if parsed_target.scheme == 'https' else 80)
            path = parsed_target.path or '/'
            if parsed_target.query:
                path += '?' + parsed_target.query

            raw_sock = p_proxy.connect(dest_host=target_host, dest_port=target_port, timeout=10)
            raw_sock.settimeout(10)

            sock = None
            try:
                if parsed_target.scheme == 'https':
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    sock = context.wrap_socket(raw_sock, server_hostname=target_host)
                else:
                    sock = raw_sock

                sock.settimeout(10)
                request_line = f"GET {path} HTTP/1.1\r\nHost: {target_host}\r\nConnection: close\r\nUser-Agent: python-net-tool\r\n\r\n"
                sock.sendall(request_line.encode('utf-8'))

                response_data = b""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    response_data += chunk
            finally:
                # FIX 2: Selalu tutup socket
                try:
                    if sock:
                        sock.close()
                    elif raw_sock:
                        raw_sock.close()
                except Exception:
                    pass

            elapsed = round((time.perf_counter() - start) * 1000, 1)
            parts = response_data.split(b"\r\n\r\n", 1)
            headers_part = parts[0].decode('utf-8', errors='ignore')
            raw_body = parts[1] if len(parts) > 1 else b""

            # FIX 3: Decode chunked
            if "transfer-encoding: chunked" in headers_part.lower():
                raw_body = _decode_chunked(raw_body)

            body_part = raw_body.decode('utf-8', errors='ignore')
            status_line = headers_part.splitlines()[0] if headers_part.splitlines() else "HTTP/1.1 500"
            status_code = int(status_line.split()[1]) if len(status_line.split()) > 1 else 500

            if status_code == 200:
                detected_ip = "-"
                if "ip=" in body_part:
                    for line in body_part.splitlines():
                        if line.startswith("ip="):
                            detected_ip = line.split("=", 1)[1].strip()
                            break
                if not detected_ip or detected_ip == "-":
                    detected_ip = "Tidak bisa membaca IP"
                return {
                    "status": "Aktif",
                    "proxy": f"socks4://{p_host}:{p_port}",
                    "detected_ip": detected_ip,
                    "latency_ms": elapsed,
                    "detail": "Koneksi SOCKS4 berhasil via python-socks."
                }
            else:
                return {
                    "status": "Gagal",
                    "proxy": f"socks4://{p_host}:{p_port}",
                    "detected_ip": "-",
                    "latency_ms": elapsed,
                    "detail": f"HTTP Status Code: {status_code}"
                }
        else:
            proxy_string = (
                f"socks5://{username}:{password}@{p_host}:{p_port}" if (proto == "socks5" and username) else
                f"socks5://{p_host}:{p_port}" if proto == "socks5" else
                f"https://{username}:{password}@{p_host}:{p_port}" if (proto == "https" and username) else
                f"https://{p_host}:{p_port}" if proto == "https" else
                f"http://{username}:{password}@{p_host}:{p_port}" if username else
                f"http://{p_host}:{p_port}"
            )

            response = httpx.get(effective_target, proxy=proxy_string, trust_env=False, follow_redirects=True, timeout=10.0)
            elapsed = round((time.perf_counter() - start) * 1000, 1)

            if response.status_code == 200:
                detected_ip = "-"
                try:
                    data = response.json()
                    detected_ip = data.get("origin", "-")
                except Exception:
                    text = response.text
                    if "ip=" in text:
                        for line in text.splitlines():
                            if line.startswith("ip="):
                                detected_ip = line.split("=", 1)[1].strip()
                                break
                if not detected_ip or detected_ip == "-":
                    detected_ip = "Tidak bisa membaca IP"
                return {
                    "status": "Aktif",
                    "proxy": proxy_string,
                    "detected_ip": detected_ip,
                    "latency_ms": elapsed,
                    "detail": "Koneksi berhasil dan proxy merespons dengan baik."
                }
            else:
                return {
                    "status": "Gagal",
                    "proxy": proxy_string,
                    "detected_ip": "-",
                    "latency_ms": elapsed,
                    "detail": f"HTTP Status Code: {response.status_code}"
                }
    except Exception as e:
        return {
            "status": "Gagal",
            "proxy": f"{proto}://{p_host}:{p_port}",
            "detected_ip": "-",
            "latency_ms": 0,
            "detail": f"Error: {str(e)}"
        }