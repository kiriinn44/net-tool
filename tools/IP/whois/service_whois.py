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
import copy
import ipaddress
import json
import re
import threading
import time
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
BOOTSTRAP_CACHE_TTL_SECONDS = 3600
_deadline_context = contextvars.ContextVar("whois_deadline", default=None)
_bootstrap_cache = {}
_bootstrap_cache_lock = threading.Lock()
_LOOKUP_ERRORS = (
    httpx.HTTPError,
    TimeoutError,
    OSError,
    json.JSONDecodeError,
    ValueError,
)

# Tanpa library Public Suffix List, suffix publik multi-label yang umum
# dicatat manual. Daftar ini sengaja konservatif: suffix yang tidak dikenal
# tidak ditebak, domain hanya direduksi ke dua label terakhir.
SUFFIX_PUBLIK_MULTI_LABEL = frozenset(
    """
    ac.id biz.id co.id desa.id go.id mil.id my.id net.id or.id ponpes.id
    sch.id war.net.id web.id
    ac.uk co.uk gov.uk ltd.uk me.uk mod.uk net.uk nhs.uk org.uk plc.uk
    police.uk sch.uk
    ad.jp co.jp ed.jp go.jp gr.jp lg.jp ne.jp or.jp ac.jp
    ac.kr co.kr es.kr go.kr hs.kr kg.kr ms.kr ne.kr or.kr pe.kr re.kr sc.kr
    asn.au com.au edu.au gov.au id.au net.au org.au
    ac.nz co.nz cri.nz geek.nz gen.nz govt.nz health.nz iwi.nz maori.nz
    mil.nz net.nz org.nz parliament.nz school.nz
    art.br com.br edu.br gov.br mil.br net.br org.br
    ac.cn com.cn edu.cn gov.cn mil.cn net.cn org.cn
    club.tw com.tw ebiz.tw edu.tw game.tw gov.tw idv.tw net.tw org.tw
    com.hk edu.hk gov.hk idv.hk net.hk org.hk
    com.sg edu.sg gov.sg net.sg org.sg per.sg
    com.my edu.my gov.my mil.my name.my net.my org.my
    com.ph edu.ph gov.ph i.ph mil.ph net.ph org.ph
    biz.vn com.vn edu.vn gov.vn health.vn info.vn name.vn net.vn org.vn
    pro.vn
    ac.th co.th go.th in.th mi.th net.th or.th
    ac.in co.in edu.in firm.in gen.in gov.in ind.in mil.in net.in nic.in
    org.in res.in
    ac.za co.za edu.za gov.za mil.za net.za nom.za org.za web.za
    com.mx edu.mx gob.mx net.mx org.mx
    com.ar edu.ar gob.ar int.ar mil.ar net.ar org.ar tur.ar
    com.co edu.co gov.co mil.co net.co nom.co org.co
    co.cl gob.cl gov.cl mil.cl
    com.pe edu.pe gob.pe mil.pe net.pe nom.pe org.pe
    com.ve edu.ve gob.ve mil.ve net.ve org.ve
    com.ec edu.ec gob.ec info.ec mil.ec net.ec org.ec pro.ec
    com.uy edu.uy gub.uy mil.uy net.uy org.uy
    com.py edu.py gov.py mil.py net.py org.py
    com.bo edu.bo gob.bo mil.bo net.bo org.bo
    com.gt edu.gt gob.gt ind.gt mil.gt net.gt org.gt
    ac.cr co.cr ed.cr fi.cr go.cr or.cr sa.cr
    ac.pa com.pa edu.pa gob.pa mil.pa net.pa org.pa sld.pa
    art.do com.do edu.do gob.do mil.do net.do org.do web.do
    ac.pr com.pr edu.pr est.pr gov.pr isla.pr net.pr org.pr pro.pr prof.pr
    ac.il co.il gov.il idf.il k12.il muni.il net.il org.il
    com.eg edu.eg eun.eg gov.eg mil.eg net.eg org.eg sci.eg
    biz.pk com.pk edu.pk fam.pk gov.pk net.pk org.pk web.pk
    ac.bd com.bd edu.bd gov.bd info.bd mil.bd net.bd org.bd tv.bd
    com.np edu.np gov.np info.np mil.np name.np net.np org.np pro.np
    ac.lk com.lk edu.lk gov.lk int.lk net.lk org.lk sch.lk soc.lk web.lk
    com.kh edu.kh gov.kh mil.kh net.kh org.kh per.kh
    com.mm edu.mm gov.mm net.mm org.mm
    com.bn edu.bn gov.bn net.bn org.bn
    av.tr bel.tr biz.tr com.tr edu.tr gov.tr info.tr k12.tr mil.tr name.tr
    net.tr org.tr pol.tr pro.tr tsk.tr web.tr
    agro.pl aid.pl atm.pl auto.pl biz.pl com.pl e-mail.pl edu.pl gov.pl
    gsm.pl handel.pl info.pl mail.pl media.pl miasta.pl mil.pl net.pl
    nieruchomosci.pl nom.pl org.pl pc.pl powiat.pl priv.pl realestate.pl
    rel.pl sex.pl shop.pl sklep.pl sos.pl szkola.pl targi.pl tm.pl
    tourism.pl travel.pl turystyka.pl
    com.ua edu.ua gov.ua in.ua net.ua org.ua
    ac.ru com.ru edu.ru gov.ru int.ru mil.ru net.ru org.ru pp.ru
    com.es edu.es gob.es nom.es org.es
    com.pt edu.pt gov.pt int.pt net.pt nome.pt org.pt publ.pt
    edu.it gov.it
    com.gr edu.gr gov.gr net.gr org.gr
    com.ng edu.ng gov.ng mil.ng mobi.ng name.ng net.ng org.ng sch.ng
    ac.ke co.ke go.ke info.ke me.ke mobi.ke ne.ke or.ke sc.ke
    com.gh edu.gh gov.gh mil.gh net.gh org.gh
    ac.tz co.tz go.tz hotel.tz info.tz me.tz mil.tz mobi.tz ne.tz or.tz tv.tz
    ac.ug co.ug go.ug ne.ug or.ug sc.ug
    ac.zm co.zm edu.zm gov.zm mil.zm net.zm org.zm sch.zm
    ac.zw co.zw edu.zw gov.zw net.zw org.zw
    co.ao ed.ao gv.ao it.ao og.ao pb.ao
    ac.mz co.mz edu.mz gov.mz net.mz org.mz
    biz.et com.et edu.et gov.et info.et mil.et name.et net.et org.et
    com.sa edu.sa gov.sa med.sa net.sa org.sa pub.sa sch.sa
    ac.ae co.ae gov.ae mil.ae net.ae org.ae sch.ae
    com.qa edu.qa gov.qa mil.qa name.qa net.qa org.qa sch.qa
    com.kw edu.kw gov.kw net.kw org.kw
    ac.om co.om com.om edu.om gov.om med.om mil.om museum.om net.om
    org.om pro.om sch.om
    biz.bh cc.bh com.bh edu.bh gov.bh info.bh me.bh net.bh org.bh
    com.jo edu.jo gov.jo mil.jo name.jo net.jo org.jo sch.jo
    com.lb edu.lb gov.lb net.lb org.lb
    com.iq edu.iq gov.iq mil.iq net.iq org.iq
    ac.ir co.ir gov.ir id.ir net.ir org.ir sch.ir
    com.af edu.af gov.af net.af org.af
    com.uz edu.uz gov.uz mil.uz net.uz org.uz
    com.kz edu.kz gov.kz mil.kz net.kz org.kz
    """.split()
)

# Suffix privat yang umum (bagian private Public Suffix List). Mereduksi
# www.user.github.io ke github.io saja akan membuat rule DOMAIN-SUFFIX
# terlalu luas, jadi domain terdaftarnya dianggap user.github.io.
SUFFIX_PRIVAT_MULTI_LABEL = frozenset(
    """
    appspot.com azurewebsites.net bitbucket.io blogspot.com cloudfront.net
    deno.dev duckdns.org dyndns.org firebaseapp.com fly.dev gitbook.io
    github.io gitlab.io glitch.me herokuapp.com hf.space netlify.app
    ngrok-free.app ngrok.io no-ip.org now.sh onrender.com pages.dev
    pythonanywhere.com r2.dev readthedocs.io replit.app repl.co
    s3.amazonaws.com streamlit.app surge.sh trycloudflare.com vercel.app
    web.app wordpress.com workers.dev
    """.split()
)

# Jaringan non-publik yang tidak boleh dikirim ke RDAP/RIPEstat. Daftar
# eksplisit dipakai agar kategorinya jelas dan tidak bergantung penuh pada
# perbedaan is_private/is_global antar versi Python.
JARINGAN_NON_PUBLIK = (
    (ipaddress.ip_network("198.18.0.0/15"), "fake-IP/benchmarking 198.18.0.0/15"),
    (ipaddress.ip_network("192.0.2.0/24"), "documentation TEST-NET-1"),
    (ipaddress.ip_network("198.51.100.0/24"), "documentation TEST-NET-2"),
    (ipaddress.ip_network("203.0.113.0/24"), "documentation TEST-NET-3"),
    (ipaddress.ip_network("2001:db8::/32"), "documentation IPv6"),
    (ipaddress.ip_network("127.0.0.0/8"), "loopback"),
    (ipaddress.ip_network("::1/128"), "loopback"),
    (ipaddress.ip_network("169.254.0.0/16"), "link-local"),
    (ipaddress.ip_network("fe80::/10"), "link-local"),
    (ipaddress.ip_network("10.0.0.0/8"), "private"),
    (ipaddress.ip_network("172.16.0.0/12"), "private"),
    (ipaddress.ip_network("192.168.0.0/16"), "private"),
    (ipaddress.ip_network("fc00::/7"), "private/unique-local"),
    (ipaddress.ip_network("100.64.0.0/10"), "shared/CGNAT"),
    (ipaddress.ip_network("0.0.0.0/8"), "reserved/unspecified"),
    (ipaddress.ip_network("::/128"), "unspecified"),
    (ipaddress.ip_network("224.0.0.0/4"), "multicast"),
    (ipaddress.ip_network("ff00::/8"), "multicast"),
    (ipaddress.ip_network("240.0.0.0/4"), "reserved"),
    (ipaddress.ip_network("192.88.99.0/24"), "reserved/deprecated 6to4 relay"),
)


def normalisasi_domain(teks):
    domain = (teks or "").strip().lower()
    domain = re.sub(r"^https?://", "", domain)
    domain = domain.split("/")[0].split("?")[0].split("#")[0]
    domain = domain.rsplit("@", 1)[-1]
    if domain.startswith("["):
        raise ValueError(f"'{domain}' bukan domain yang valid, contoh: github.com")
    domain = domain.split(":")[0].rstrip(".")
    if not domain or "." not in domain:
        raise ValueError(f"'{domain}' bukan domain yang valid, contoh: github.com")
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise ValueError(f"'{domain}' bukan domain yang valid.") from e
    labels = domain.split(".")
    if (
        len(domain) > 253
        or any(
            not label
            or len(label) > 63
            or not re.fullmatch(r"[a-z0-9-]+", label)
            or label.startswith("-")
            or label.endswith("-")
            for label in labels
        )
        or labels[-1].isdigit()
    ):
        raise ValueError(f"'{domain}' bukan domain yang valid, contoh: github.com")
    return domain


def domain_terdaftar(domain):
    """Reduksi hostname/subdomain ke domain terdaftar tanpa library PSL.

    www.example.com -> example.com, www.example.co.id -> example.co.id,
    www.user.github.io -> user.github.io. Input yang hanya berupa suffix
    publik (mis. co.id) ditolak karena bukan domain yang bisa didaftarkan.
    """
    domain = normalisasi_domain(domain)
    labels = domain.split(".")
    suffix_len = 0
    suffix_privat = False
    # Suffix terpanjang yang dikenal menang (mis. war.net.id, s3.amazonaws.com).
    for panjang in range(min(4, len(labels)), 1, -1):
        kandidat = ".".join(labels[-panjang:])
        if kandidat in SUFFIX_PRIVAT_MULTI_LABEL:
            suffix_len = panjang
            suffix_privat = True
            break
        if kandidat in SUFFIX_PUBLIK_MULTI_LABEL:
            suffix_len = panjang
            break
    if not suffix_len and re.fullmatch(
        r"(k12|cc|lib|dst|state)\.[a-z]{2}\.us", ".".join(labels[-3:])
    ):
        suffix_len = 3
    if suffix_len:
        if len(labels) == suffix_len:
            # github.io sendiri adalah domain terdaftar; co.id bukan.
            if suffix_privat:
                return domain
            raise ValueError(
                f"'{domain}' adalah suffix publik, bukan domain terdaftar. "
                f"Contoh: example.{domain}"
            )
        return ".".join(labels[-(suffix_len + 1):])
    return ".".join(labels[-2:])


def _kategori_ip_non_publik(alamat):
    for jaringan, kategori in JARINGAN_NON_PUBLIK:
        if alamat.version == jaringan.version and alamat in jaringan:
            return kategori
    if alamat.is_loopback:
        return "loopback"
    if alamat.is_link_local:
        return "link-local"
    if alamat.is_multicast:
        return "multicast"
    if alamat.is_unspecified:
        return "unspecified"
    if alamat.is_reserved:
        return "reserved"
    if alamat.is_private or not alamat.is_global:
        return "private/non-global"
    return None


def pastikan_ip_publik(ip):
    """Kembalikan objek IP publik, atau tolak sebelum request eksternal."""
    try:
        alamat = ipaddress.ip_address(str(ip).strip())
    except ValueError as e:
        raise ValueError(f"'{ip}' bukan alamat IP yang valid.") from e
    # ::ffff:192.168.1.1 harus dinilai sebagai IPv4 di dalamnya.
    if alamat.version == 6 and alamat.ipv4_mapped is not None:
        alamat = alamat.ipv4_mapped
    kategori = _kategori_ip_non_publik(alamat)
    if kategori:
        raise ValueError(
            f"IP {alamat} adalah {kategori}, jadi tidak dikirim ke "
            "RDAP/RIPEstat. WHOIS hanya untuk IP publik/global."
        )
    return alamat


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


def bersihkan_cache_bootstrap():
    with _bootstrap_cache_lock:
        _bootstrap_cache.clear()


def _ambil_bootstrap_iana(url):
    """Ambil direktori bootstrap IANA dengan cache TTL.

    Bootstrap yang sama dipakai berulang untuk domain/IP/ASN, jadi tidak
    perlu diunduh pada setiap lookup. Kegagalan tidak di-cache; bila cache
    kedaluwarsa dan refresh gagal, salinan lama tetap dipakai.
    """
    sekarang = time.monotonic()
    with _bootstrap_cache_lock:
        entri = _bootstrap_cache.get(url)
        if entri is not None and entri[0] > sekarang:
            return copy.deepcopy(entri[1])
        try:
            data = ambil_json_rdap(url, "application/json")
        except _LOOKUP_ERRORS:
            if entri is not None:
                return copy.deepcopy(entri[1])
            raise
        if not isinstance(data, dict) or not isinstance(
            data.get("services"), list
        ):
            if entri is not None:
                return copy.deepcopy(entri[1])
            raise ValueError(f"Direktori bootstrap IANA tidak valid: {url}")
        _bootstrap_cache[url] = (
            sekarang + BOOTSTRAP_CACHE_TTL_SECONDS,
            copy.deepcopy(data),
        )
        return copy.deepcopy(data)


def cek_apakah_ip(teks):
    try:
        ipaddress.ip_address(teks.strip())
        return True
    except ValueError:
        return False


def cari_ip_asli_pakai_doh(domain):
    # Host persis yang diinput yang di-resolve (www bisa beda IP dari apex);
    # reduksi ke domain terdaftar hanya untuk RDAP dan rule.
    domain = normalisasi_domain(domain)
    error_terakhir = ""
    resolvers = [
        resolver
        for name in DOH_RESOLVER_NAMES
        for resolver in DOH_RESOLVERS
        if resolver["name"] == name
    ]
    # A dulu di semua resolver, baru AAAA, agar domain AAAA-only tetap
    # didukung tanpa mengubah preferensi IPv4 yang sudah ada.
    for tipe_record, versi_ip in (("A", 4), ("AAAA", 6)):
        for resolver in resolvers:
            # _lookup_resolver memakai IP bootstrap + SNI hostname asli dan
            # trust_env=False, jadi tidak kena fake-IP maupun proxy sistem.
            result = _lookup_resolver(
                resolver, domain, tipe_record, deadline=_deadline_context.get()
            )
            if not result["success"]:
                error_terakhir = result["status"]
                continue
            ada_jawaban_ditolak = False
            for jawab in result["records"]:
                if jawab.get("type") != tipe_record or not jawab.get("data"):
                    continue
                try:
                    alamat = pastikan_ip_publik(str(jawab["data"]).strip())
                except ValueError as e:
                    # Jawaban fake-IP/private/documentation dilewati dan
                    # tidak pernah diteruskan ke RDAP/RIPEstat.
                    error_terakhir = str(e)
                    ada_jawaban_ditolak = True
                    continue
                if alamat.version != versi_ip:
                    continue
                return str(alamat), domain
            if not ada_jawaban_ditolak and "tidak dikirim" not in error_terakhir:
                error_terakhir = (
                    f"DoH {resolver['name']} tidak ada jawaban "
                    f"{tipe_record} publik"
                )
    raise ValueError(f"Tidak bisa cari IP asli untuk '{domain}' pakai DoH. Error terakhir: {error_terakhir}")


def cari_rdap_domain(domain):
    domain = domain_terdaftar(domain)
    try:
        bootstrap = _ambil_bootstrap_iana(RDAP_DOMAIN_BOOTSTRAP)
    except _LOOKUP_ERRORS as e:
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
        except _LOOKUP_ERRORS as e:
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
        "domain_terdaftar": domain,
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
    alamat = pastikan_ip_publik(ip)
    bootstrap_url = f"https://data.iana.org/rdap/ipv{alamat.version}.json"
    errors = []
    try:
        bootstrap = _ambil_bootstrap_iana(bootstrap_url)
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
                except _LOOKUP_ERRORS as e:
                    errors.append(str(e))
    except _LOOKUP_ERRORS as e:
        errors.append(str(e))

    fallback = RDAP_CADANGAN if alamat.version == 4 else ["https://rdap.db.ripe.net/ip/{ip}", "https://rdap.apnic.net/ip/{ip}"]
    for template in fallback:
        try:
            return ambil_json_rdap(
                template.format(ip=alamat),
                "application/rdap+json, application/json",
            )
        except _LOOKUP_ERRORS as e:
            errors.append(str(e))
    detail = errors[-1] if errors else "server RDAP tidak memberikan data"
    raise ValueError(f"'{alamat}' tidak ketemu di RDAP: {detail}")


def cari_rdap_asn(asn):
    asn = int(asn)
    if not 0 <= asn <= 4294967295:
        raise ValueError(f"ASN AS{asn} tidak valid.")
    bootstrap = _ambil_bootstrap_iana(RDAP_ASN_BOOTSTRAP)
    for ranges, urls in bootstrap.get("services", []):
        for asn_range in ranges:
            try:
                awal, akhir = (int(value) for value in str(asn_range).split("-", 1))
            except ValueError:
                continue
            if awal <= asn <= akhir:
                errors = []
                for base in urls:
                    try:
                        return ambil_json_rdap(
                            f"{base.rstrip('/')}/autnum/{asn}",
                            "application/rdap+json, application/json",
                        )
                    except _LOOKUP_ERRORS as e:
                        errors.append(str(e))
                detail = errors[-1] if errors else "server RDAP ASN tidak memberikan data"
                raise ValueError(f"RDAP ASN AS{asn} gagal mengambil data: {detail}")
    raise ValueError(f"ASN AS{asn} tidak ditemukan di direktori RDAP IANA.")


def cari_info_asn_ip(ip):
    alamat = pastikan_ip_publik(ip)
    response = ambil_json_rdap(
        RIPESTAT_NETWORK_INFO.format(ip=quote(str(alamat), safe=":.")),
        "application/json",
    )
    info = response.get("data", {}) if isinstance(response, dict) else {}
    if not isinstance(info, dict):
        info = {}
    asns = info.get("asns", [])
    prefix = info.get("prefix") or "-"
    if prefix != "-":
        try:
            ipaddress.ip_network(str(prefix), strict=False)
            prefix = str(prefix)
        except ValueError:
            prefix = "-"
    if not asns:
        if prefix == "-":
            raise ValueError(f"RIPEstat tidak menemukan ASN asal untuk IP {alamat}.")
        # Prefix BGP tetap hasil parsial yang berguna walau ASN kosong.
        return {
            "asn": "-",
            "prefix": prefix,
            "rdap": {},
            "asn_error": f"RIPEstat tidak menemukan ASN asal untuk IP {alamat}.",
        }
    try:
        asn = int(asns[0])
    except (TypeError, ValueError) as e:
        raise ValueError(f"RIPEstat mengirim ASN tidak valid untuk IP {alamat}.") from e
    try:
        asn_data = cari_rdap_asn(asn)
    except _LOOKUP_ERRORS as e:
        # ASN + prefix dari RIPEstat jangan hilang hanya karena RDAP ASN gagal.
        return {
            "asn": f"AS{asn}",
            "prefix": prefix,
            "rdap": {},
            "asn_error": f"RDAP ASN AS{asn} tidak tersedia: {e}",
        }
    return {
        "asn": f"AS{asn}",
        "prefix": prefix,
        "rdap": asn_data,
    }


def _vcard_properties(entity):
    vcard = entity.get("vcardArray", [])
    if len(vcard) > 1 and isinstance(vcard[1], list):
        return [item for item in vcard[1] if isinstance(item, list) and len(item) >= 4]
    return []


def olah_hasil_rdap(data_rdap, ip_input, domain_input="", data_asn=None):
    data_rdap = data_rdap or {}
    start = data_rdap.get("startAddress", "")
    end = data_rdap.get("endAddress", "")
    nama = data_rdap.get("name", "-")
    negara = data_rdap.get("country", "-") or "-"
    pemilik = "-"
    organisasi = "-"
    lokasi = "-"
    asn = data_asn.get("asn", "-") if data_asn else "-"
    prefix_bgp = data_asn.get("prefix", "-") if data_asn else "-"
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
        asn_rdap = data_asn.get("rdap", {}) or {}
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
        "prefix_bgp": prefix_bgp or "-",
        "prefix": prefix_bgp or "-",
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
    if data_asn and data_asn.get("asn_error"):
        hasil["asn_error"] = data_asn["asn_error"]
    return hasil


def _hasil_ip_parsial(ip):
    """Lookup RDAP IP dan ASN/RIPEstat secara mandiri.

    Mengembalikan (hasil, daftar_error). Hasil None hanya bila keduanya
    gagal; kegagalan salah satu tidak menghapus data dari yang lain.
    """
    data_rdap = None
    data_asn = None
    errors = []
    rdap_error = None
    asn_error = None
    try:
        data_rdap = cari_rdap_ip(ip)
    except _LOOKUP_ERRORS as e:
        rdap_error = f"Data RDAP IP tidak tersedia: {e}"
        errors.append(rdap_error)
    try:
        data_asn = cari_info_asn_ip(ip)
    except _LOOKUP_ERRORS as e:
        asn_error = f"Informasi ASN/organisasi tidak tersedia: {e}"
        errors.append(asn_error)
    if data_rdap is None and data_asn is None:
        return None, errors
    hasil = olah_hasil_rdap(data_rdap or {}, ip, data_asn=data_asn)
    if rdap_error:
        hasil["rdap_error"] = rdap_error
    if asn_error:
        hasil["asn_error"] = asn_error
    return hasil, errors


def _cek_input_dengan_deadline(target):
    target = (target or "").strip()
    if not target:
        raise ValueError("Isi dulu IP atau domain-nya, contoh: 1.1.1.1 atau github.com")
    if cek_apakah_ip(target):
        # Tolak IP non-publik sebelum request eksternal apa pun.
        alamat = pastikan_ip_publik(target)
        hasil, errors = _hasil_ip_parsial(str(alamat))
        if hasil is None:
            raise ValueError(
                f"Lookup IP {alamat} gagal. " + " ".join(errors)
            )
        hasil["sumber_ip"] = "Langsung dari input IP, tidak pakai DoH"
        return hasil

    host_input = normalisasi_domain(target)
    domain = domain_terdaftar(host_input)
    domain_error = None
    try:
        data_domain = cari_rdap_domain(domain)
        hasil = olah_hasil_rdap_domain(data_domain, domain)
    except _LOOKUP_ERRORS as e:
        # Registrasi gagal bukan alasan membuang data IP yang masih bisa
        # diambil; keduanya tetap ditampilkan terpisah dan diberi label.
        domain_error = str(e)
        hasil = olah_hasil_rdap_domain({}, domain)
        hasil["domain_error"] = domain_error
    hasil["domain_input"] = host_input
    hasil["domain_terdaftar"] = domain
    if host_input != domain:
        hasil["catatan_domain"] = (
            f"Input {host_input} direduksi ke domain terdaftar {domain} "
            "untuk RDAP dan rule DOMAIN-SUFFIX."
        )
    try:
        ip_asli, _ = cari_ip_asli_pakai_doh(host_input)
        hasil["ip"] = ip_asli
        hasil["sumber_ip"] = f"IP asli dari DoH (HTTPS), domain {host_input} -> IP {ip_asli}"
        ip_info, ip_errors = _hasil_ip_parsial(ip_asli)
        if ip_info is not None:
            hasil["ip_info"] = ip_info
        else:
            hasil["ip_error"] = " ".join(ip_errors)
    except ValueError as e:
        hasil["ip_error"] = str(e)
    if domain_error and "ip_info" not in hasil:
        detail_ip = hasil.get("ip_error", "data IP tidak tersedia")
        raise ValueError(f"{domain_error} Data IP juga tidak tersedia: {detail_ip}")
    return hasil


def cek_input(target):
    token = _deadline_context.set(Deadline(WHOIS_DEADLINE_SECONDS))
    try:
        return _cek_input_dengan_deadline(target)
    finally:
        _deadline_context.reset(token)
