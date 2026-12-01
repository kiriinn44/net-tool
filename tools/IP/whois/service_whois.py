# KTP service_whois.py | Rumus WHOIS + DoH | Lokasi tools/IP/whois/service_whois.py
# File apa: Rumus WHOIS, ngitung doang, tidak ada Request, tidak ada Form, tidak ada HTML
# Fungsi: Terima IP atau domain, kalau domain, cari IP asli dulu pakai DoH, baru cek RDAP IP itu
# Konsep: DoH = DNS lewat HTTPS port 443. DNS biasa pakai port 53, dipegang OpenClash jadi 198.18.x.x. DoH pakai HTTPS, tidak dipegang OpenClash, jadi dapet IP asli.
# Kalau input IP: Langsung RDAP, tidak perlu DoH
# Kalau input domain: DoH dulu, dapet IP asli, baru RDAP IP itu
# Kalau error: Teriak pakai raise, router.py yang nangkep pakai try except, terus tampilin ke HTML
# File berhubungan: router.py (yang manggil file ini), whois.html (yang nampilin hasilnya), config.py (render + sidebar)
import ipaddress
import json
import re
import urllib.request
import urllib.error
DOH_URLS = ["https://dns.google/resolve?name={domain}&type=A", "https://cloudflare-dns.com/dns-query?name={domain}&type=A"]
RDAP_CADANGAN = ["https://rdap.db.ripe.net/ip/{ip}", "https://rdap.apnic.net/ip/{ip}", "https://rdap.arin.net/ip/{ip}"]
def cek_apakah_ip(teks):
    try:
        ipaddress.ip_address(teks.strip())
        return True
    except ValueError:
        return False
def cari_ip_asli_pakai_doh(domain):
    domain = domain.strip().lower()
    domain = re.sub(r"^https?://", "", domain)
    domain = domain.split("/")[0].split(":")[0]
    if not domain or "." not in domain:
        raise ValueError(f"'{domain}' bukan domain yang valid, contoh: github.com")
    error_terakhir = ""
    for template in DOH_URLS:
        url = template.format(domain=domain)
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8", "ignore"))
            for jawab in data.get("Answer", []):
                if jawab.get("type") == 1 and jawab.get("data"):
                    ip = jawab["data"].strip()
                    if ip.startswith("198.18."):
                        continue
                    ipaddress.ip_address(ip)
                    return ip, domain
            error_terakhir = f"DoH {url} tidak ada jawaban A"
        except Exception as e:
            error_terakhir = str(e)
            continue
    raise ValueError(f"Tidak bisa cari IP asli untuk '{domain}' pakai DoH. Error terakhir: {error_terakhir}")
def cari_rdap_ip(ip):
    try:
        with urllib.request.urlopen("https://data.iana.org/rdap/ipv4.json", timeout=8) as resp:
            bootstrap = json.loads(resp.read().decode("utf-8", "ignore"))
        for layanan in bootstrap.get("services", []):
            ranges, urls = layanan[0], layanan[1]
            for base in urls:
                try:
                    req = urllib.request.Request(f"{base}ip/{ip}", headers={"Accept": "application/json"})
                    with urllib.request.urlopen(req, timeout=8) as r2:
                        return json.loads(r2.read().decode("utf-8", "ignore"))
                except Exception:
                    continue
    except Exception:
        pass
    for template in RDAP_CADANGAN:
        try:
            req = urllib.request.Request(template.format(ip=ip), headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                return json.loads(resp.read().decode("utf-8", "ignore"))
        except Exception:
            continue
    raise ValueError(f"'{ip}' tidak ketemu di RDAP. Cek lagi ketikannya, atau IP itu memang tidak ada.")
def olah_hasil_rdap(data_rdap, ip_input, domain_input=""):
    start = data_rdap.get("startAddress", "")
    end = data_rdap.get("endAddress", "")
    nama = data_rdap.get("name", "-")
    negara = "-"
    pemilik = "-"
    asn = "-"
    abuse = "-"
    for ent in data_rdap.get("entities", []):
        roles = ent.get("roles", [])
        if "abuse" in roles:
            try:
                for bagian in ent.get("vcardArray", [None, []])[1]:
                    if bagian[0] == "email":
                        abuse = bagian[3]
            except Exception:
                pass
        if ent.get("vcardArray"):
            try:
                for bagian in ent["vcardArray"][1]:
                    if bagian[0] == "fn" and pemilik == "-":
                        pemilik = bagian[3]
                    if bagian[0] == "adr":
                        try:
                            negara = str(bagian[3][-1]).upper()
                        except Exception:
                            pass
            except Exception:
                pass
    cidr = "-"
    jumlah = 0
    try:
        ip_awal = ipaddress.ip_address(start)
        ip_akhir = ipaddress.ip_address(end)
        jumlah = int(ip_akhir) - int(ip_awal) + 1
        for prefix in range(32, -1, -1):
            if (1 << (32 - prefix)) == jumlah:
                net = ipaddress.ip_network(f"{start}/{prefix}", strict=False)
                if str(net.network_address) == start:
                    cidr = f"{start}/{prefix}"
                    break
        if cidr == "-":
            cidr = f"{start} - {end}"
    except Exception:
        cidr = f"{start} - {end}"
    if domain_input:
        rule = f"DOMAIN-SUFFIX,{domain_input},PROXY"
    else:
        rule = f"IP-CIDR,{cidr},PROXY,no-resolve" if cidr != "-" else f"IP-CIDR,{ip_input}/32,PROXY,no-resolve"
    hasil = {
        "ip": ip_input,
        "domain": domain_input,
        "tipe": "IP",
        "asn": asn,
        "cidr": cidr,
        "net_range": f"{start} - {end}" if start and end else "-",
        "netrange": f"{start} - {end}" if start and end else "-",
        "nama_network": nama,
        "owner": pemilik,
        "pemilik": pemilik,
        "negara": negara,
        "jumlah_ip": jumlah,
        "jumlah": jumlah,
        "status": data_rdap.get("status", ["-"])[0] if data_rdap.get("status") else "-",
        "abuse": abuse,
        "rule_openclash": rule,
    }
    return hasil
def cek_input(target):
    target = (target or "").strip()
    if not target:
        raise ValueError("Isi dulu IP atau domain-nya, contoh: 1.1.1.1 atau github.com")
    if cek_apakah_ip(target):
        data = cari_rdap_ip(target)
        hasil = olah_hasil_rdap(data, target, "")
        hasil["sumber_ip"] = "Langsung dari input IP, tidak pakai DoH"
        return hasil
    ip_asli, domain_bersih = cari_ip_asli_pakai_doh(target)
    data = cari_rdap_ip(ip_asli)
    hasil = olah_hasil_rdap(data, ip_asli, domain_bersih)
    hasil["sumber_ip"] = f"IP asli dari DoH (HTTPS), bukan Fake-IP 198.18.x.x. Domain {domain_bersih} -> IP {ip_asli}"
    return hasil
