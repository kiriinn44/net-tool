# KTP service_whois.py | Lookup RDAP IP + domain | tools/IP/whois/service_whois.py
# File apa: Service lookup RDAP, tanpa route, form, atau HTML.
# Fungsi: Mengambil data registrasi domain dan informasi jaringan IP.
# Route: Dipanggil tools/IP/whois/router.py pada POST /ip/whois.
# Konsep: Domain diambil dari RDAP domain; info IP tetap menjadi hasil terpisah.
# Kalau error: ValueError diteruskan ke router untuk ditampilkan dengan jelas.
# Kapan edit: Ubah lookup dan pemetaan data RDAP di sini.
# File berhubungan: router.py, whois.html, meta.py.
# Konsep: DoH = DNS lewat HTTPS port 443. DNS biasa pakai port 53, dipegang OpenClash jadi 198.18.x.x. DoH pakai HTTPS, tidak dipegang OpenClash, jadi dapet IP asli.
# Kalau input IP: Langsung RDAP, tidak perlu DoH
import contextvars
import ipaddress
import json
import re
import urllib.error
from urllib.parse import quote

import httpx

from external_limits import Deadline, read_response_limited
from tools.DNS.dns_lookup.service_dns import DOH_RESOLVERS, _lookup_resolver

DOH_RESOLVER_NAMES = ("Google DNS-over-HTTPS", "Cloudflare DNS-over-HTTPS")
RDAP_CADANGAN = ["https://rdap.db.ripe.net/ip/{ip}", "https://rdap.apnic.net/ip/{ip}", "https://rdap.arin.net/ip/{ip}"]
RDAP_DOMAIN_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
RDAP_ASN_BOOTSTRAP = "https://data.iana.org/rdap/asn.json"
RIPESTAT_NETWORK_INFO = "https://stat.ripe.net/data/network-info/data.json?resource={ip}"
WHOIS_DEADLINE_SECONDS = 20
MAX_RDAP_RESPONSE_BYTES = 2 * 1024 * 1024
_deadline_context = contextvars.ContextVar("whois_deadline", default=None)


def normalisasi_domain(teks):
    domain = teks.strip().lower()
    domain = re.sub(r"^https?://", "", domain)
    domain = domain.split("/")[0].split(":")[0].rstrip(".")
    if not domain or "." not in domain:
        raise ValueError(f"'{domain}' bukan domain yang valid, contoh: github.com")
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise ValueError(f"'{domain}' bukan domain yang valid.") from e


def ambil_json_rdap(url, accept):
    # Direct request: jangan ikuti proxy sistem/environment.
    deadline = _deadline_context.get()
    timeout = deadline.timeout(8) if deadline is not None else 8
    with httpx.Client(timeout=timeout, trust_env=False, proxy=None) as client:
        with client.stream(
            "GET", url, headers={"Accept": accept}
        ) as response:
            response.raise_for_status()
            if deadline is not None:
                deadline.check()
            content = read_response_limited(
                response, MAX_RDAP_RESPONSE_BYTES
            )
        return json.loads(content.decode("utf-8", "ignore"))


def cek_apakah_ip(teks):
    try:
        ipaddress.ip_address(teks.strip())
        return True
    except ValueError:
        return False
def cari_ip_asli_pakai_doh(domain):
    domain = normalisasi_domain(domain)
    error_terakhir = ""
    resolvers = [
        resolver
        for name in DOH_RESOLVER_NAMES
        for resolver in DOH_RESOLVERS
        if resolver["name"] == name
    ]
    for resolver in resolvers:
        # _lookup_resolver memakai IP bootstrap + SNI hostname asli dan
        # trust_env=False, jadi tidak kena fake-IP maupun proxy sistem.
        result = _lookup_resolver(
            resolver, domain, "A", deadline=_deadline_context.get()
        )
        if not result["success"]:
            error_terakhir = result["status"]
            continue
        for jawab in result["records"]:
            if jawab.get("type") == "A" and jawab.get("data"):
                ip = str(jawab["data"]).strip()
                if ip.startswith("198.18."):
                    continue
                ipaddress.ip_address(ip)
                return ip, domain
        error_terakhir = f"DoH {resolver['name']} tidak ada jawaban A"
    raise ValueError(f"Tidak bisa cari IP asli untuk '{domain}' pakai DoH. Error terakhir: {error_terakhir}")


def cari_rdap_domain(domain):
    domain = normalisasi_domain(domain)
    try:
        bootstrap = ambil_json_rdap(RDAP_DOMAIN_BOOTSTRAP, "application/json")
    except (httpx.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as e:
        raise ValueError(f"RDAP domain '{domain}' gagal membaca direktori IANA: {e}") from e

    services = bootstrap.get("services", [])
    labels = domain.split(".")
    bases = []
    for index in range(len(labels)):
        suffix = ".".join(labels[index:])
        for service in services:
            if len(service) >= 2 and suffix in [item.lower() for item in service[0]]:
                bases = service[1]
                break
        if bases:
            break
    if not bases:
        raise ValueError(f"RDAP domain '{domain}' tidak tersedia untuk TLD .{labels[-1]}.")

    errors = []
    encoded_domain = quote(domain, safe=".-")
    for base in bases:
        url = f"{base.rstrip('/')}/domain/{encoded_domain}"
        try:
            data = ambil_json_rdap(url, "application/rdap+json, application/json")
        except (httpx.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as e:
            errors.append(str(e))
            continue
        if not isinstance(data, dict) or not any(
            key in data for key in ("ldhName", "events", "nameservers")
        ):
            errors.append("respons bukan data RDAP domain yang valid")
            continue
        return data

    detail = errors[-1] if errors else "server RDAP tidak memberikan URL layanan"
    raise ValueError(f"RDAP domain '{domain}' gagal mengambil data registrasi: {detail}")


def olah_hasil_rdap_domain(data_rdap, domain):
    events = {}
    for event in data_rdap.get("events", []):
        action = event.get("eventAction", "").lower()
        date = event.get("eventDate", "-")
        if action and action not in events:
            events[action] = date

    registrar = "-"
    abuse = "-"
    for entity in data_rdap.get("entities", []):
        roles = entity.get("roles", [])
        vcard = entity.get("vcardArray", [])
        properties = vcard[1] if len(vcard) > 1 and isinstance(vcard[1], list) else []
        for prop in properties:
            if len(prop) < 4:
                continue
            if "registrar" in roles and prop[0] == "fn" and registrar == "-":
                registrar = prop[3]
            if "abuse" in roles and prop[0] == "email" and abuse == "-":
                abuse = prop[3]
        if "registrar" in roles and registrar == "-":
            registrar = entity.get("handle", "-")

    nameservers = [
        item.get("ldhName", "-")
        for item in data_rdap.get("nameservers", [])
        if item.get("ldhName")
    ]
    return {
        "tipe": "Domain",
        "domain": data_rdap.get("ldhName", domain),
        "ip": "-",
        "registrar": registrar,
        "dibuat": events.get("registration", "-"),
        "expired": events.get("expiration", "-"),
        "update_terakhir": events.get("last changed", "-"),
        "nameserver": ", ".join(nameservers) if nameservers else "-",
        "status": ", ".join(data_rdap.get("status", [])) or "-",
        "abuse": abuse,
        "rule_openclash": f"DOMAIN-SUFFIX,{domain},PROXY",
    }


def cari_rdap_ip(ip):
    alamat = ipaddress.ip_address(ip)
    bootstrap_url = f"https://data.iana.org/rdap/ipv{alamat.version}.json"
    errors = []
    try:
        bootstrap = ambil_json_rdap(bootstrap_url, "application/json")
        for ranges, urls in bootstrap.get("services", []):
            if not any(
                alamat in ipaddress.ip_network(network, strict=False)
                for network in ranges
            ):
                continue
            for base in urls:
                try:
                    return ambil_json_rdap(
                        f"{base.rstrip('/')}/ip/{alamat}",
                        "application/rdap+json, application/json",
                    )
                except (httpx.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as e:
                    errors.append(str(e))
    except (httpx.HTTPError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as e:
        errors.append(str(e))

    fallback = RDAP_CADANGAN if alamat.version == 4 else ["https://rdap.db.ripe.net/ip/{ip}", "https://rdap.apnic.net/ip/{ip}"]
    for template in fallback:
        try:
            return ambil_json_rdap(
                template.format(ip=alamat),
                "application/rdap+json, application/json",
            )
        except (httpx.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as e:
            errors.append(str(e))
    detail = errors[-1] if errors else "server RDAP tidak memberikan data"
    raise ValueError(f"'{ip}' tidak ketemu di RDAP: {detail}")


def cari_rdap_asn(asn):
    bootstrap = ambil_json_rdap(RDAP_ASN_BOOTSTRAP, "application/json")
    for ranges, urls in bootstrap.get("services", []):
        for asn_range in ranges:
            awal, akhir = (int(value) for value in asn_range.split("-", 1))
            if awal <= asn <= akhir:
                errors = []
                for base in urls:
                    try:
                        return ambil_json_rdap(
                            f"{base.rstrip('/')}/autnum/{asn}",
                            "application/rdap+json, application/json",
                        )
                    except (httpx.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as e:
                        errors.append(str(e))
                detail = errors[-1] if errors else "server RDAP ASN tidak memberikan data"
                raise ValueError(f"RDAP ASN AS{asn} gagal mengambil data: {detail}")
    raise ValueError(f"ASN AS{asn} tidak ditemukan di direktori RDAP IANA.")


def cari_info_asn_ip(ip):
    response = ambil_json_rdap(
        RIPESTAT_NETWORK_INFO.format(ip=quote(ip, safe=":.")),
        "application/json",
    )
    info = response.get("data", {})
    asns = info.get("asns", [])
    if not asns:
        raise ValueError(f"RIPEstat tidak menemukan ASN asal untuk IP {ip}.")
    asn_data = cari_rdap_asn(int(asns[0]))
    return {
        "asn": f"AS{asns[0]}",
        "prefix": info.get("prefix", "-"),
        "rdap": asn_data,
    }


def _vcard_properties(entity):
    vcard = entity.get("vcardArray", [])
    if len(vcard) > 1 and isinstance(vcard[1], list):
        return [item for item in vcard[1] if isinstance(item, list) and len(item) >= 4]
    return []


def olah_hasil_rdap(data_rdap, ip_input, domain_input="", data_asn=None):
    start = data_rdap.get("startAddress", "")
    end = data_rdap.get("endAddress", "")
    nama = data_rdap.get("name", "-")
    negara = data_rdap.get("country", "-") or "-"
    pemilik = "-"
    organisasi = "-"
    lokasi = "-"
    asn = data_asn.get("asn", "-") if data_asn else "-"
    abuse = "-"
    for ent in data_rdap.get("entities", []):
        roles = ent.get("roles", [])
        for bagian in _vcard_properties(ent):
            if bagian[0] == "email" and "abuse" in roles and abuse == "-":
                abuse = bagian[3]
            elif bagian[0] == "fn" and pemilik == "-":
                pemilik = bagian[3]
            elif bagian[0] == "org" and organisasi == "-":
                value = bagian[3]
                organisasi = value[0] if isinstance(value, list) and value else value
            elif bagian[0] == "adr" and isinstance(bagian[3], list):
                alamat = [str(value) for value in bagian[3] if value]
                if alamat:
                    lokasi = ", ".join(alamat[:-1]) or "-"
                    negara = str(alamat[-1]).upper()
    if data_asn:
        asn_rdap = data_asn.get("rdap", {})
        asn_name = asn_rdap.get("name")
        if asn_name:
            organisasi = asn_name
        for entity in asn_rdap.get("entities", []):
            for bagian in _vcard_properties(entity):
                if bagian[0] == "org":
                    value = bagian[3]
                    organisasi = value[0] if isinstance(value, list) and value else value
                    break
                if bagian[0] == "fn" and organisasi == "-":
                    organisasi = bagian[3]
    cidr = "-"
    jumlah = 0
    rule_cidr = []
    prefix_tunggal = 32
    try:
        ip_awal = ipaddress.ip_address(start)
        ip_akhir = ipaddress.ip_address(end)
        if ip_awal.version != ip_akhir.version or ip_akhir < ip_awal:
            raise ValueError("Range RDAP tidak valid.")
        jumlah = int(ip_akhir) - int(ip_awal) + 1
        networks = list(
            ipaddress.summarize_address_range(ip_awal, ip_akhir)
        )
        cidr = (
            str(networks[0])
            if len(networks) == 1
            else f"{start} - {end}"
        )
        tipe_rule = "IP-CIDR6" if ip_awal.version == 6 else "IP-CIDR"
        rule_cidr = [
            f"{tipe_rule},{network},PROXY,no-resolve"
            for network in networks
        ]
        prefix_tunggal = ip_awal.max_prefixlen
    except ValueError:
        cidr = f"{start} - {end}" if start and end else "-"
        try:
            ip_tunggal = ipaddress.ip_address(ip_input)
        except ValueError:
            ip_tunggal = None
        if ip_tunggal is not None:
            prefix_tunggal = ip_tunggal.max_prefixlen
            tipe_rule = (
                "IP-CIDR6" if ip_tunggal.version == 6 else "IP-CIDR"
            )
            rule_cidr = [
                f"{tipe_rule},{ip_tunggal}/{prefix_tunggal},PROXY,no-resolve"
            ]
    if domain_input:
        rule = f"DOMAIN-SUFFIX,{domain_input},PROXY"
    else:
        rule = "\n".join(rule_cidr)
    hasil = {
        "ip": ip_input,
        "domain": domain_input,
        "tipe": "IP",
        "asn": asn,
        "cidr": cidr,
        "net_range": f"{start} - {end}" if start and end else "-",
        "netrange": f"{start} - {end}" if start and end else "-",
        "nama_network": nama,
        "organisasi": organisasi if organisasi != "-" else pemilik,
        "lokasi": lokasi,
        "owner": pemilik,
        "pemilik": pemilik,
        "negara": negara,
        "jumlah_ip": jumlah,
        "jumlah": jumlah,
        "status": data_rdap.get("status", ["-"])[0] if data_rdap.get("status") else "-",
        "abuse": abuse,
        "rule_openclash": rule,
        "rule_openclash_cidr": rule_cidr,
        "prefix_tunggal": prefix_tunggal,
    }
    return hasil
def _cek_input_dengan_deadline(target):
    target = (target or "").strip()
    if not target:
        raise ValueError("Isi dulu IP atau domain-nya, contoh: 1.1.1.1 atau github.com")
    if cek_apakah_ip(target):
        data = cari_rdap_ip(target)
        try:
            data_asn = cari_info_asn_ip(target)
            hasil = olah_hasil_rdap(data, target, "", data_asn)
        except (httpx.HTTPError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as e:
            hasil = olah_hasil_rdap(data, target, "")
            hasil["asn_error"] = f"Informasi ASN/organisasi tidak tersedia: {e}"
        hasil["sumber_ip"] = "Langsung dari input IP, tidak pakai DoH"
        return hasil

    domain = normalisasi_domain(target)
    data_domain = cari_rdap_domain(domain)
    hasil = olah_hasil_rdap_domain(data_domain, domain)
    try:
        ip_asli, _ = cari_ip_asli_pakai_doh(domain)
        data_ip = cari_rdap_ip(ip_asli)
        hasil["ip"] = ip_asli
        try:
            data_asn = cari_info_asn_ip(ip_asli)
            hasil["ip_info"] = olah_hasil_rdap(data_ip, ip_asli, data_asn=data_asn)
        except (httpx.HTTPError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as e:
            hasil["ip_info"] = olah_hasil_rdap(data_ip, ip_asli)
            hasil["ip_info"]["asn_error"] = f"Informasi ASN/organisasi tidak tersedia: {e}"
        hasil["sumber_ip"] = f"IP asli dari DoH (HTTPS), domain {domain} -> IP {ip_asli}"
    except ValueError as e:
        hasil["ip_error"] = str(e)
    return hasil


def cek_input(target):
    token = _deadline_context.set(Deadline(WHOIS_DEADLINE_SECONDS))
    try:
        return _cek_input_dengan_deadline(target)
    finally:
        _deadline_context.reset(token)
