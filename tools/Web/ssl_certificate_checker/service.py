"""SSL Certificate Checker: inspeksi sertifikat TLS port 443.

Dua handshake dipakai dengan tujuan berbeda:
1. Inspeksi tanpa verifikasi untuk mengambil sertifikat apa adanya,
   termasuk yang expired/self-signed/mismatch.
2. Verifikasi normal seperti browser untuk menilai kepercayaan dan
   kecocokan hostname.
Tidak ada data HTTP yang dikirim pada kedua koneksi.
"""

import hashlib
import ipaddress
import socket
import ssl
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID

from external_limits import Deadline, DeadlineExceeded
from tools.Web.web_common import (
    MAX_CONNECTION_ATTEMPTS,
    WEB_DEADLINE_SECONDS,
    WebTargetError,
    connect_pinned_ip,
    friendly_network_error,
    inspection_tls_context,
    parse_ssl_target,
    resolve_public_ips,
    verified_tls_context,
    wrap_tls,
)


WIB = timezone(timedelta(hours=7), name="WIB")


def _format_datetime(value):
    return {
        "utc": value.astimezone(timezone.utc).strftime("%d %b %Y %H:%M UTC"),
        "wib": value.astimezone(WIB).strftime("%d %b %Y %H:%M WIB"),
        "iso": value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def _cert_datetime(cert, aware_name, naive_name):
    value = getattr(cert, aware_name, None)
    if value is None:
        value = getattr(cert, naive_name)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _name_text(name):
    try:
        return name.rfc4514_string()
    except Exception:
        return ", ".join(
            f"{attribute.oid._name or attribute.oid.dotted_string}={attribute.value}"
            for attribute in name
        )


def _san_values(cert):
    try:
        extension = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
    except x509.ExtensionNotFound:
        return [], []
    dns_names = list(extension.get_values_for_type(x509.DNSName))
    ip_names = [
        str(value)
        for value in extension.get_values_for_type(x509.IPAddress)
    ]
    return dns_names, ip_names


def hostname_matches(host, dns_names, ip_names):
    """Cocokkan hostname/IP ke SAN; wildcard hanya satu label."""
    try:
        target_ip = ipaddress.ip_address(host)
    except ValueError:
        target_ip = None
    if target_ip is not None:
        return any(
            ipaddress.ip_address(value) == target_ip
            for value in ip_names
            if _is_ip(value)
        )

    host = host.lower().rstrip(".")
    for pattern in dns_names:
        pattern = str(pattern).lower().rstrip(".")
        if pattern == host:
            return True
        if pattern.startswith("*."):
            suffix = pattern[2:]
            if host.endswith("." + suffix):
                left = host[: -(len(suffix) + 1)]
                if left and "." not in left:
                    return True
    return False


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _public_key_description(cert):
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size} bit"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC {key.curve.name} ({key.key_size} bit)"
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448"
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA {key.key_size} bit"
    return type(key).__name__.replace("PublicKey", "")


def _signature_description(cert):
    oid = cert.signature_algorithm_oid
    name = getattr(oid, "_name", None) or oid.dotted_string
    try:
        hash_algorithm = cert.signature_hash_algorithm
    except Exception:
        hash_algorithm = None
    if isinstance(hash_algorithm, hashes.HashAlgorithm):
        return f"{name} ({hash_algorithm.name.upper()})"
    return name


def _is_self_signed(cert):
    if cert.subject != cert.issuer:
        return False
    try:
        cert.verify_directly_issued_by(cert)
        return True
    except Exception:
        return False


def parse_certificate_der(der, host, *, now=None):
    """Parse detail sertifikat leaf dan nilai masalah yang spesifik."""
    if now is None:
        now = datetime.now(timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception as error:
        raise WebTargetError(
            "Sertifikat yang disajikan server tidak dapat dibaca."
        ) from error

    dns_names, ip_names = _san_values(cert)
    not_before = _cert_datetime(
        cert, "not_valid_before_utc", "not_valid_before"
    )
    not_after = _cert_datetime(
        cert, "not_valid_after_utc", "not_valid_after"
    )
    seconds_left = (not_after - now).total_seconds()
    days_left = int(seconds_left // 86400)
    hostname_ok = hostname_matches(host, dns_names, ip_names)
    self_signed = _is_self_signed(cert)

    problems = []
    warnings = []
    if now < not_before:
        problems.append("Sertifikat belum mulai berlaku.")
    if now > not_after:
        problems.append("Sertifikat sudah kedaluwarsa.")
    elif seconds_left <= 30 * 86400:
        warnings.append(
            "Sertifikat akan kedaluwarsa dalam 30 hari atau kurang; "
            "segera perpanjang."
        )
    if not hostname_ok:
        problems.append(
            "Hostname target tidak cocok dengan SAN sertifikat."
        )
    if self_signed:
        problems.append(
            "Sertifikat self-signed, sehingga tidak tepercaya untuk publik."
        )

    fingerprint = hashlib.sha256(der).hexdigest().upper()
    fingerprint = ":".join(
        fingerprint[index : index + 2]
        for index in range(0, len(fingerprint), 2)
    )
    return {
        "subject": _name_text(cert.subject),
        "issuer": _name_text(cert.issuer),
        "san_dns": dns_names,
        "san_ip": ip_names,
        "not_before": _format_datetime(not_before),
        "not_after": _format_datetime(not_after),
        "days_left": days_left,
        "expired": now > not_after,
        "not_yet_valid": now < not_before,
        "hostname_matches": hostname_ok,
        "self_signed": self_signed,
        "serial_hex": format(cert.serial_number, "X"),
        "serial_decimal": str(cert.serial_number),
        "fingerprint_sha256": fingerprint,
        "signature_algorithm": _signature_description(cert),
        "public_key": _public_key_description(cert),
        "problems": problems,
        "warnings": warnings,
    }


def _classify_verification_error(error, cert_info):
    """Ubah kegagalan verifikasi menjadi alasan spesifik dan aman."""
    if cert_info["expired"]:
        return "Sertifikat sudah kedaluwarsa."
    if cert_info["not_yet_valid"]:
        return "Sertifikat belum mulai berlaku."
    if not cert_info["hostname_matches"]:
        return "Hostname target tidak cocok dengan SAN sertifikat."
    if cert_info["self_signed"]:
        return "Sertifikat self-signed dan tidak tepercaya untuk publik."
    message = str(error).lower()
    if "hostname mismatch" in message or "doesn't match" in message:
        return "Hostname target tidak cocok dengan sertifikat."
    if "expired" in message:
        return "Sertifikat sudah kedaluwarsa."
    if "self-signed" in message or "self signed" in message:
        return "Sertifikat self-signed dan tidak tepercaya untuk publik."
    if (
        "unable to get local issuer" in message
        or "unable to verify the first certificate" in message
        or "certificate chain" in message
    ):
        return (
            "Rantai sertifikat tidak lengkap atau penerbitnya "
            "tidak tepercaya."
        )
    if "revoked" in message:
        return "Sertifikat telah dicabut (revoked)."
    return "Sertifikat tidak lolos verifikasi kepercayaan."


def _inspect_connection(host, ip, deadline, connect, wrap, context_factory):
    raw_sock = connect(ip, 443, deadline)
    tls_sock = None
    try:
        tls_sock = wrap(raw_sock, host, deadline, context_factory())
        der = tls_sock.getpeercert(binary_form=True)
        if not der:
            raise WebTargetError("Server tidak menyajikan sertifikat TLS.")
        cipher = tls_sock.cipher()
        return {
            "der": der,
            "tls_version": tls_sock.version(),
            "cipher": cipher[0] if cipher else None,
            "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else None,
            "alpn": tls_sock.selected_alpn_protocol(),
        }
    finally:
        for sock in (tls_sock, raw_sock):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


def _verify_connection(host, ip, deadline, connect, wrap, context_factory):
    raw_sock = connect(ip, 443, deadline)
    tls_sock = None
    try:
        tls_sock = wrap(raw_sock, host, deadline, context_factory())
        return tls_sock.getpeercert(binary_form=True)
    finally:
        for sock in (tls_sock, raw_sock):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


def check_ssl_certificate(
    raw_target,
    *,
    deadline=None,
    lookup=None,
    connect=connect_pinned_ip,
    wrap=wrap_tls,
    inspection_context=inspection_tls_context,
    verified_context=verified_tls_context,
    now=None,
):
    """Periksa sertifikat target; detail tetap tampil bila bermasalah."""
    target = parse_ssl_target(raw_target)
    if deadline is None:
        deadline = Deadline(WEB_DEADLINE_SECONDS)
    resolve_kwargs = {} if lookup is None else {"lookup": lookup}
    ips = resolve_public_ips(target["host"], deadline, **resolve_kwargs)

    inspection = None
    connected_ip = None
    last_error = None
    for ip in ips[:MAX_CONNECTION_ATTEMPTS]:
        try:
            inspection = _inspect_connection(
                target["host"],
                ip,
                deadline,
                connect,
                wrap,
                inspection_context,
            )
            connected_ip = ip
            break
        except DeadlineExceeded:
            raise WebTargetError("Batas waktu pemeriksaan habis.") from None
        except Exception as error:  # coba IP tervalidasi berikutnya
            last_error = error
            deadline.check()
    if inspection is None:
        raise WebTargetError(friendly_network_error(last_error, tls=True))

    cert_info = parse_certificate_der(
        inspection["der"], target["host"], now=now
    )
    problems = list(cert_info.pop("problems"))
    warnings = list(cert_info.pop("warnings"))

    verification_status = "Tidak dapat diverifikasi"
    verification_detail = None
    try:
        verified_der = _verify_connection(
            target["host"],
            connected_ip,
            deadline,
            connect,
            wrap,
            verified_context,
        )
    except ssl.SSLCertVerificationError as error:
        verification_status = "Tidak tepercaya / bermasalah"
        verification_detail = _classify_verification_error(error, cert_info)
        if verification_detail not in problems:
            problems.append(verification_detail)
    except DeadlineExceeded:
        verification_status = "Tidak dapat diverifikasi"
        verification_detail = "Batas waktu verifikasi habis."
        warnings.append(verification_detail)
    except Exception as error:
        verification_status = "Tidak dapat diverifikasi"
        verification_detail = friendly_network_error(error, tls=True)
        warnings.append(
            "Handshake verifikasi gagal, jadi kepercayaan sertifikat "
            "belum dapat dipastikan."
        )
    else:
        if verified_der and verified_der != inspection["der"]:
            verification_status = "Perlu dicek"
            verification_detail = (
                "Sertifikat berubah antara koneksi inspeksi dan "
                "koneksi verifikasi."
            )
            warnings.append(verification_detail)
        elif problems:
            verification_status = "Tidak tepercaya / bermasalah"
            verification_detail = problems[0]
        else:
            verification_status = "Tepercaya"
            verification_detail = (
                "Rantai sertifikat dan hostname lolos verifikasi."
            )

    if problems:
        status = "Bermasalah"
        status_class = "warning"
    elif warnings or verification_status != "Tepercaya":
        status = "Perlu perhatian"
        status_class = "neutral"
    else:
        status = "Valid"
        status_class = "safe"

    return {
        **target,
        "connected_ip": connected_ip,
        "resolved_ips": list(ips),
        "tls_version": inspection["tls_version"],
        "cipher": inspection["cipher"],
        "cipher_bits": inspection["cipher_bits"],
        "alpn": inspection["alpn"],
        "certificate": cert_info,
        "verification_status": verification_status,
        "verification_detail": verification_detail,
        "problems": problems,
        "warnings": warnings,
        "status": status,
        "status_class": status_class,
    }
