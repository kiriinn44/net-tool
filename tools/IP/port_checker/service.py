"""Port Checker TCP dengan target publik tervalidasi.

Tool ini hanya membuka koneksi TCP ke IP hasil resolusi DoH direct yang
sudah divalidasi sebagai unicast global. Tidak ada banner grabbing,
payload protokol, UDP, DNS sistem, atau proxy sistem/environment.
"""

import errno
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor

from external_limits import Deadline, DeadlineExceeded
from tools.Web.web_common import (
    WebTargetError,
    connect_pinned_ip,
    parse_host_target,
    resolve_public_ips,
)


MAX_PORTS = 20
MAX_IPS_CHECKED = 4
MAX_CONNECTION_ATTEMPTS = 40
MAX_CONCURRENCY = 10
CONNECT_TIMEOUT_SECONDS = 2
TOTAL_DEADLINE_SECONDS = 15
MAX_MANUAL_PORTS_LENGTH = 256

# Urutan ini juga urutan checkbox di form.
COMMON_PORTS = (
    (21, "FTP"),
    (22, "SSH"),
    (25, "SMTP"),
    (53, "DNS"),
    (80, "HTTP"),
    (110, "POP3"),
    (143, "IMAP"),
    (443, "HTTPS"),
    (993, "IMAPS"),
    (995, "POP3S"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (6379, "Redis"),
    (8080, "HTTP-alt"),
    (8443, "HTTPS-alt"),
)
COMMON_PORT_NAMES = dict(COMMON_PORTS)
DEFAULT_PRESET_PORTS = (80, 443)

# Nama layanan hanya petunjuk nomor port umum, bukan identifikasi banner.
SERVICE_NAMES = {
    **COMMON_PORT_NAMES,
    23: "Telnet",
    123: "NTP",
    389: "LDAP",
    465: "SMTPS",
    587: "SMTP submission",
    636: "LDAPS",
    1433: "Microsoft SQL Server",
    1521: "Oracle Database",
    1723: "PPTP",
    2049: "NFS",
    27017: "MongoDB",
    11211: "Memcached",
}

_PORT_TOKEN_RE = re.compile(r"^(\d+)(?:-(\d+))?$")


class PortCheckerError(ValueError):
    """Input Port Checker tidak valid atau target tidak dapat diperiksa."""


def _validate_port(port):
    if isinstance(port, bool) or not isinstance(port, int):
        raise PortCheckerError("Port harus berupa angka antara 1 dan 65535.")
    if not 1 <= port <= 65535:
        raise PortCheckerError("Port harus antara 1 dan 65535.")
    return port


def parse_ports(preset_ports=(), manual_ports="", explicit_port=None):
    """Gabungkan preset, input manual/range, dan port eksplisit target.

    Range diperiksa ukurannya sebelum diekspansi. Hasil unik terurut dan
    dibatasi maksimal 20 port per submit.
    """
    ports = set()

    for raw_port in preset_ports or ():
        try:
            port = int(raw_port)
        except (TypeError, ValueError) as error:
            raise PortCheckerError("Pilihan port umum tidak valid.") from error
        _validate_port(port)
        if port not in COMMON_PORT_NAMES:
            raise PortCheckerError("Pilihan port umum tidak dikenal.")
        ports.add(port)

    manual = "" if manual_ports is None else str(manual_ports).strip()
    if len(manual) > MAX_MANUAL_PORTS_LENGTH:
        raise PortCheckerError(
            "Input port manual terlalu panjang "
            f"(maksimal {MAX_MANUAL_PORTS_LENGTH} karakter)."
        )
    if manual:
        tokens = [token for token in re.split(r"[\s,;]+", manual) if token]
        if not tokens:
            raise PortCheckerError("Format daftar port manual tidak valid.")
        for token in tokens:
            match = _PORT_TOKEN_RE.fullmatch(token)
            if not match:
                raise PortCheckerError(
                    "Format port manual harus seperti 22,80,443,8000-8010."
                )
            start = _validate_port(int(match.group(1)))
            end = _validate_port(int(match.group(2))) if match.group(2) else start
            if end < start:
                raise PortCheckerError(
                    "Range port harus dari angka kecil ke angka besar."
                )
            range_size = end - start + 1
            if range_size > MAX_PORTS:
                raise PortCheckerError(
                    f"Range port terlalu besar; maksimal {MAX_PORTS} port "
                    "unik per pemeriksaan."
                )
            ports.update(range(start, end + 1))
            if len(ports) > MAX_PORTS:
                raise PortCheckerError(
                    f"Maksimal {MAX_PORTS} port unik per pemeriksaan."
                )

    if explicit_port is not None:
        ports.add(_validate_port(int(explicit_port)))

    if not ports:
        raise PortCheckerError(
            "Pilih minimal satu port umum atau isi port manual."
        )
    if len(ports) > MAX_PORTS:
        raise PortCheckerError(
            f"Maksimal {MAX_PORTS} port unik per pemeriksaan."
        )
    return tuple(sorted(ports))


def _status_for_error(error):
    if isinstance(error, ConnectionRefusedError):
        return "closed", "Tertutup"
    if isinstance(error, (DeadlineExceeded, TimeoutError, socket.timeout)):
        return "timeout", "Timeout / tidak merespons"
    if isinstance(error, OSError):
        if error.errno == errno.ETIMEDOUT:
            return "timeout", "Timeout / tidak merespons"
        if error.errno in {errno.EHOSTUNREACH, errno.ENETUNREACH}:
            return "unreachable", "Tidak terjangkau"
    return "error", "Error"


def _latency_label(elapsed_seconds):
    """Label latensi yang tidak menampilkan kegagalan instan sebagai 0 ms."""
    elapsed_ms = max(0.0, elapsed_seconds * 1000)
    if elapsed_ms < 1:
        return "<1 ms"
    return f"{round(elapsed_ms)} ms"


def _check_one(ip, port, deadline, *, connect, clock):
    started = clock()
    sock = None
    try:
        deadline.check()
        sock = connect(
            ip,
            port,
            deadline,
            timeout_seconds=CONNECT_TIMEOUT_SECONDS,
        )
        status, label = "open", "Terbuka"
    except Exception as error:  # Status per port, bukan error submit.
        status, label = _status_for_error(error)
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    elapsed_seconds = max(0.0, clock() - started)
    return {
        "ip": ip,
        "port": port,
        "service": SERVICE_NAMES.get(port, "Tidak dikenal"),
        "status": status,
        "status_label": label,
        "latency_ms": round(elapsed_seconds * 1000),
        "latency_label": _latency_label(elapsed_seconds),
    }


def check_ports(
    target,
    preset_ports=DEFAULT_PRESET_PORTS,
    manual_ports="",
    *,
    resolver=resolve_public_ips,
    connect=connect_pinned_ip,
    clock=time.monotonic,
    deadline_seconds=TOTAL_DEADLINE_SECONDS,
    max_concurrency=MAX_CONCURRENCY,
):
    """Periksa port TCP target publik dengan batas percobaan yang jelas."""
    try:
        parsed = parse_host_target(target)
        ports = parse_ports(
            preset_ports,
            manual_ports,
            explicit_port=parsed["explicit_port"],
        )
    except WebTargetError as error:
        raise PortCheckerError(str(error)) from error

    deadline = Deadline(deadline_seconds, clock=clock)
    started = clock()
    try:
        resolved_ips = tuple(resolver(parsed["host"], deadline))
    except WebTargetError as error:
        raise PortCheckerError(str(error)) from error
    except DeadlineExceeded as error:
        raise PortCheckerError("Batas waktu pemeriksaan habis.") from error
    except Exception as error:
        raise PortCheckerError(
            "Hostname target tidak dapat di-resolve dengan aman."
        ) from error

    if not resolved_ips:
        raise PortCheckerError("Target tidak mempunyai alamat IP publik.")

    max_ips_by_attempts = max(1, MAX_CONNECTION_ATTEMPTS // len(ports))
    ip_limit = min(MAX_IPS_CHECKED, max_ips_by_attempts, len(resolved_ips))
    checked_ips = resolved_ips[:ip_limit]
    unchecked_ips = resolved_ips[ip_limit:]

    jobs = [(ip, port) for ip in checked_ips for port in ports]
    workers = max(1, min(max_concurrency, MAX_CONCURRENCY, len(jobs)))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        rows = list(
            executor.map(
                lambda job: _check_one(
                    job[0], job[1], deadline, connect=connect, clock=clock
                ),
                jobs,
            )
        )

    ip_order = {ip: index for index, ip in enumerate(checked_ips)}
    rows.sort(key=lambda row: (ip_order[row["ip"]], row["port"]))
    open_count = sum(1 for row in rows if row["status"] == "open")

    return {
        "host": parsed["host"],
        "host_display": parsed["host_display"],
        "explicit_port": parsed["explicit_port"],
        "ports": ports,
        "resolved_ips": resolved_ips,
        "checked_ips": checked_ips,
        "unchecked_ips": unchecked_ips,
        "rows": rows,
        "open_count": open_count,
        "total_count": len(rows),
        "elapsed_ms": max(0, round((clock() - started) * 1000)),
    }
