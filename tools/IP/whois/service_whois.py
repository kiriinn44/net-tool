# KTP service_whois.py | Otak WHOIS BERSIH, sesuai regulasi IANA -> RIR | Lokasi tools/IP/whois/service_whois.py
# File apa: Cek WHOIS, HANYA dari RIR resmi, tidak pakai API gratisan
# Regulasi: IANA -> RIR (APNIC/ARIN/RIPE/LACNIC/AFRINIC) -> LIR/ISP. Yang boleh jawab cuma RIR yang megang blok IP itu (RFC 7482 RDAP, RFC 3912 WHOIS)
# Alur BERSIH (tidak cak-acak, tidak campur sumber):
#   1. Tentuin RIR dari IANA bootstrap (https://data.iana.org/rdap/ipv4.json)
#   2. Tanya langsung ke RDAP RIR itu (misal https://rdap.apnic.net/ip/103.13.207.70)
#   3. Ikutin referral kalau ada (link rel=related / alternate di RDAP)
#   4. Ambil ASN/CIDR/Owner dari situ DOANG. Kalau kosong, tampil "-", JANGAN dikarang.
# DILARANG: ipapi.co, rdap.org sebagai sumber utama, ngarang ASN/CIDR/Owner, campur 3 sumber.
# Kalau error: Tampil pesan + sumbernya, tidak crash, tidak ngarang.

import json
import urllib.request
import ipaddress

TIMEOUT = 15
IANA_BOOTSTRAP = "https://data.iana.org/rdap/ipv4.json"

def _get_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "NET-TOOL/1.0", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))

def _cari_rir(ip_s):
    # Langkah 1: Tanya IANA, IP ini blok RIR mana? Ini sesuai regulasi, tidak nebak.
    # IANA bootstrap isinya: services = [[["103.0.0.0/8", ...], ["https://rdap.apnic.net/"]], ...]
    try:
        data = _get_json(IANA_BOOTSTRAP)
        ip = ipaddress.ip_address(ip_s)
        for entry in data.get("services", []):
            ranges, urls = entry[0], entry[1]
            for cidr in ranges:
                try:
                    if ip in ipaddress.ip_network(cidr, strict=False):
                        # Balikin base URL RIR-nya, misal https://rdap.apnic.net/
                        return urls[0], cidr
                except Exception:
                    continue
    except Exception as e:
        raise RuntimeError(f"Gagal tanya IANA bootstrap ({IANA_BOOTSTRAP}): {e}")
    return None, None

def _ambil_nama(entity):
    try:
        for item in entity.get("vCard", [])[1]:
            if item[0] == "fn":
                return item[3]
    except Exception:
        pass
    return "-"

def _ambil_email(entity):
    try:
        for item in entity.get("vCard", [])[1]:
            if item[0] == "email":
                return item[3]
    except Exception:
        pass
    return "-"

def _ambil_negara(entity):
    try:
        for item in entity.get("vCard", [])[1]:
            if item[0] == "adr":
                parts = [str(x) for x in item[3] if x]
                return ", ".join(parts) if parts else "-"
    except Exception:
        pass
    return "-"

def _cari_entity(data, roles):
    for ent in data.get("entities", []):
        if any(x in ent.get("roles", []) for x in roles):
            return ent
    return {}

def _parse_rdap(data):
    # Ambil data dari 1 response RDAP RIR, tidak campur sumber lain
    start = data.get("startAddress", "-")
    end = data.get("endAddress", "-")
    # CIDR: hitung dari start-end, JANGAN ambil dari cidr0_cidrs doang (kadang kosong)
    cidr = "-"
    if start != "-" and end != "-":
        try:
            nets = list(ipaddress.summarize_address_range(ipaddress.ip_address(start), ipaddress.ip_address(end)))
            if len(nets) == 1:
                cidr = str(nets[0])
            else:
                cidr = ", ".join(str(n) for n in nets[:3])
                if len(nets) > 3:
                    cidr += f" (+{len(nets)-3} lagi)"
        except Exception:
            cidr = f"{start} - {end}"
    # Kalau start-end kosong, baru coba cidr0_cidrs sebagai cadangan (masih dari RIR yang sama, bukan sumber lain)
    if cidr == "-" and data.get("cidr0_cidrs"):
        c = data["cidr0_cidrs"][0]
        if c.get("v4prefix"):
            cidr = f"{c['v4prefix']}/{c['length']}"
        elif c.get("v6prefix"):
            cidr = f"{c['v6prefix']}/{c['length']}"
    # ASN: dari entities yang handle-nya ASxxxx
    asn = "-"
    for ent in data.get("entities", []):
        h = ent.get("handle", "")
        if h.upper().startswith("AS"):
            asn = h.upper()
            break
    # Owner: dari registrant / administrative, kalau kosong, dari name
    owner_ent = _cari_entity(data, ["registrant", "administrative"])
    owner = _ambil_nama(owner_ent) if owner_ent else "-"
    if owner == "-" and data.get("name"):
        owner = data["name"]
    # Negara: dari vCard registrant, kalau kosong, dari country
    negara = _ambil_negara(owner_ent) if owner_ent else "-"
    if negara == "-" and data.get("country"):
        negara = data["country"]
    # Abuse
    abuse_ent = _cari_entity(data, ["abuse"])
    abuse = _ambil_email(abuse_ent) if abuse_ent else "-"
    # Nama network
    nama_network = data.get("name", "-")
    status = ", ".join(data.get("status", [])) or "-"
    # Referral: kalau RIR bilang "tanya ke sini lagi", ambil link-nya
    referral = None
    for link in data.get("links", []):
        # rel=related / alternate yang href-nya RDAP dan beda dari URL sekarang
        if link.get("rel") in ("related", "alternate") and "rdap" in link.get("href", ""):
            referral = link["href"]
            break
    return {
        "start": start, "end": end, "cidr": cidr, "asn": asn, "owner": owner,
        "negara": negara, "abuse": abuse, "nama_network": nama_network,
        "status": status, "referral": referral,
    }

def cek_ip(ip_str):
    ip = ipaddress.ip_address(ip_str.strip())
    ip_s = str(ip)
    # Langkah 1: Tanya IANA, RIR-nya siapa?
    rir_base, rir_block = _cari_rir(ip_s)
    if not rir_base:
        raise RuntimeError(f"IP {ip_s} tidak ketemu di IANA bootstrap. IP ini mungkin privat / reserved / belum dialokasikan.")
    # Langkah 2: Tanya langsung ke RIR itu
    url = rir_base.rstrip("/") + f"/ip/{ip_s}"
    try:
        data = _get_json(url)
    except Exception as e:
        raise RuntimeError(f"Gagal tanya RIR {rir_base} ({url}): {e}")
    hasil = _parse_rdap(data)
    # Langkah 3: Ikutin referral kalau ada, maksimal 2x, biar tidak looping
    for _ in range(2):
        if not hasil["referral"]:
            break
        # Jangan ikutin referral yang balik ke URL yang sama
        if hasil["referral"].rstrip("/") == url.rstrip("/"):
            break
        try:
            url2 = hasil["referral"]
            data2 = _get_json(url2)
            hasil2 = _parse_rdap(data2)
            # Timpa hanya yang masih kosong, jangan timpa yang sudah ada dari RIR pertama (biar tidak cak-acak)
            for k in ["start", "end", "cidr", "asn", "owner", "negara", "abuse", "nama_network", "status"]:
                if hasil.get(k, "-") in ("-", "", None) and hasil2.get(k, "-") not in ("-", "", None):
                    hasil[k] = hasil2[k]
            # Referral baru untuk loop berikutnya
            hasil["referral"] = hasil2["referral"]
            url = url2
        except Exception:
            break
    # Validasi akurasi: Kalau CIDR masih 0.0.0.0/0, itu SALAH, jangan ditampilin sebagai bener
    peringatan = ""
    if hasil["cidr"].strip() in ("0.0.0.0/0", "::/0"):
        peringatan = "RIR jawab 0.0.0.0/0 (semua IP dunia). Itu tidak valid buat 1 IP. Data ini ditolak, tampilkan - saja."
        hasil["cidr"] = "-"
    # Jumlah IP
    jumlah_ip = "-"
    try:
        if "/" in hasil["cidr"] and "," not in hasil["cidr"]:
            jumlah_ip = str(ipaddress.ip_network(hasil["cidr"], strict=False).num_addresses)
    except Exception:
        pass
    # Rule OpenClash: HANYA kalau CIDR-nya 1 network dan valid. Kalau CIDR kosong / banyak, pakai /32 dulu + peringatan
    rule = "-"
    if "/" in hasil["cidr"] and "," not in hasil["cidr"]:
        rule = f"- IP-CIDR,{hasil['cidr']},PROXY,no-resolve"
    else:
        rule = f"- IP-CIDR,{ip_s}/32,DIRECT,no-resolve"
        if not peringatan:
            peringatan = "CIDR aslinya tidak ketemu / ada banyak CIDR (gabungan). Rule di bawah pakai /32 (1 IP doang) dulu. Cek CIDR aslinya di bgp.he.net/ip/" + ip_s
    return {
        "tipe": "IP",
        "input": ip_s,
        "ip": ip_s,
        "asn": hasil["asn"],
        "cidr": hasil["cidr"],
        "net_range": f"{hasil['start']} - {hasil['end']}",
        "owner": hasil["owner"],
        "negara": hasil["negara"],
        "country": hasil["negara"],
        "abuse": hasil["abuse"],
        "nama_network": hasil["nama_network"],
        "jumlah_ip": jumlah_ip,
        "rule_openclash": rule,
        "status": hasil["status"],
        "peringatan": peringatan,
        "sumber": f"IANA bootstrap -> {rir_base} (blok {rir_block}) -> {url}",
        "rir": rir_base,
    }

def cek_domain(domain_str):
    # Domain: RDAP domain, sumbernya registry domain itu (Verisign buat .com, dll), bukan ipapi.co
    domain = domain_str.strip().lower().replace("http://", "").replace("https://", "").replace("www.", "").split("/")[0]
    data = _get_json(f"https://rdap.org/domain/{domain}")
    registrar_ent = _cari_entity(data, ["registrar"])
    registrar = _ambil_nama(registrar_ent) if registrar_ent else "-"
    abuse_ent = _cari_entity(data, ["abuse"])
    abuse = _ambil_email(abuse_ent) if abuse_ent else "-"
    def ambil_tanggal(action):
        for ev in data.get("events", []):
            if ev.get("eventAction") == action:
                return ev.get("eventDate", "-")[:10]
        return "-"
    ns = []
    for n in data.get("nameservers", []):
        if n.get("ldhName"):
            ns.append(n["ldhName"])
    return {
        "tipe": "Domain",
        "input": domain,
        "domain": domain,
        "registrar": registrar,
        "dibuat": ambil_tanggal("registration"),
        "expired": ambil_tanggal("expiration"),
        "update_terakhir": ambil_tanggal("last changed"),
        "nameserver": ", ".join(ns) if ns else "-",
        "status": ", ".join(data.get("status", [])) or "-",
        "abuse": abuse,
        "nameserver_list": ns,
        "peringatan": "",
        "sumber": "RDAP registry domain (rdap.org/domain)",
    }

def cek_input(teks):
    teks = teks.strip()
    if not teks:
        raise ValueError("Isi dulu IP / Domain-nya.")
    try:
        ipaddress.ip_address(teks)
        return cek_ip(teks)
    except ValueError:
        pass
    if "." not in teks or " " in teks:
        raise ValueError("Format salah. Contoh IP: 142.250.72.206. Contoh Domain: youtube.com")
    return cek_domain(teks)
