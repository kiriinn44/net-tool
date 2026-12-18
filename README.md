# NET-TOOL

Website belajar jaringan berbasis **FastAPI + Jinja2** (server-rendered,
bukan SPA/API JSON). Setiap tool tinggal di foldernya sendiri dan
terdaftar otomatis lewat auto-discovery, jadi menambah tool berarti
menambah folder, bukan mengedit file pusat.

Tidak ada database, login, atau session server. Tool hitung lokal
memakai modul `ipaddress` Python; tool yang butuh data luar memakai
DNS-over-HTTPS (DoH) direct, RDAP/RIPEstat, FreeIPAPI, Bash.ws
(khusus DNS Leak Test), atau koneksi TLS/HTTP langsung ke IP publik
tervalidasi (tool Web dan Port Checker).

## Daftar tool (18)

| Grup | Tool | URL |
| --- | --- | --- |
| IP | Subnet Calculator | `/subnet` |
| IP | CIDR Range Calculator | `/ip/cidr-range` |
| IP | Konverter IP | `/konverter-ip` |
| IP | Cek IP | `/ip/cek-ip` |
| IP | WHOIS Lookup | `/ip/whois` |
| IP | My Public IP | `/ip/my-ip` |
| IP | VLSM / Subnet Planner | `/ip/vlsm-planner` |
| IP | Cek IP / CIDR Overlap | `/ip/cek-cidr` |
| IP | Port Checker | `/ip/port-checker` |
| DNS | DNS Lookup | `/dns/dns-lookup` |
| DNS | Cek Propagasi DNS | `/dns/dns-propagation` |
| DNS | Reverse DNS Lookup | `/dns/reverse-dns` |
| DNS | DNS Leak Test | `/dns/dns-leak` |
| DNS | Subdomain Finder | `/dns/subdomain-finder` |
| Proxy | Cek Proxy | `/proxy/proxy-checker` |
| Proxy | OpenClash Rule Generator | `/proxy/openclash-rule` |
| Web | SSL Certificate Checker | `/web/ssl-certificate-checker` |
| Web | HTTP Header Checker | `/web/http-header-checker` |

Selain tool, ada endpoint monitoring:

- `GET /health` — JSON ringan `{"status": "ok", "tools": 18}` untuk
  uptime checker. Tidak memicu request eksternal dan tidak kena rate
  limit tool eksternal.

## Menjalankan lokal

Butuh **Python 3.12**.

### Windows (CMD)

```bat
cd /d D:\github\net-tool-html
py -3.12 -m venv venv
venv\Scripts\python.exe -m pip install -r requirements.txt
venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Lalu buka <http://127.0.0.1:8000>.

Catatan:

- Pakai Python dari `venv` project (`venv\Scripts\python.exe`), bukan
  Python global, agar versi library sama dengan yang terpin.
- `--host 127.0.0.1` membuat server hanya bisa diakses dari komputer
  sendiri. Itu pilihan aman untuk pemakaian lokal dan untuk di
  belakang Cloudflare Tunnel.

### Linux/macOS

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

## Test dan CI

```bat
venv\Scripts\python.exe -m pip install -r requirements-dev.txt
venv\Scripts\python.exe -m pytest -q
```

- `requirements.txt` berisi dependensi runtime yang **dipin persis**,
  termasuk dependensi transitif, ke versi yang teruji.
- `requirements-dev.txt` menambah pytest untuk test.
- GitHub Actions (`.github/workflows/ci.yml`) menjalankan suite penuh
  pada setiap push ke `main` dan setiap pull request, dengan Python
  3.12 dan permission token minimal (`contents: read`).
- Naikkan versi dependensi dengan sengaja lewat PR; CI yang membuktikan
  kombinasi barunya tetap hijau.

## Arsitektur

```text
main.py            Entry point: bikin app, pasang middleware, route / dan /health
config.py          scan_tools(): auto-discovery tool + sidebar + breadcrumb
icons.py           Registry SVG outline sidebar (nama ikon -> glyph inline)
rate_limit.py      Rate limit + batas konkurensi tool eksternal
security_headers.py Security header (CSP, nosniff, frame, HSTS kondisional)
errors.py          Halaman/respons error 404/405/422/429/5xx (HTML/JSON)
client_ip.py       Identitas IP klien di belakang proxy tepercaya
external_limits.py Deadline total + batas ukuran respons eksternal
tools/Web/web_common.py Resolusi DoH + validasi IP + koneksi pinned tool Web
templates/         base.html (kerangka + sidebar), index.html, error.html
static/            style.css
tools/<Grup>/<tool>/
  meta.py          KTP tool: NAMA, URL, GROUP, PARENT, ICON, ORDER
  router.py        Route GET/POST form tool
  service*.py      Logika hitung/lookup
  <tool>.html      Template tool, mewarisi templates/base.html
tests/             Suite pytest
docs/              Catatan deployment dan OpenClash
```

`config.py:scan_tools()` memindai `tools/**/router.py`, membaca
`meta.py` di folder yang sama, memvalidasi metadata dan route GET-nya,
lalu menyusun sidebar. Scanner **fail-fast**: tool yang rusak membuat
startup gagal dengan pesan jelas, bukan hilang diam-diam dari sidebar.

### Menambah tool baru

1. Buat folder `tools/<Grup>/<nama_tool>/` dengan `__init__.py` kosong.
   Nama folder memakai underscore dan harus sama dengan slug URL
   terakhir (URL `/ip/cek-ip` → folder `cek_ip`).
2. Isi `meta.py`:

   ```python
   NAMA = "Nama Tool"
   URL = "/ip/nama-tool"
   GROUP = "Tool"
   PARENT = "IP"      # induk di sidebar: IP, DNS, Proxy, ...
   ICON = "search"  # nama ikon outline dari registry icons.py
   ORDER = 8          # urutan tampil di sidebar
   ```

   `ICON` adalah nama ikon outline di registry `icons.py`, bukan emoji
   atau SVG mentah. Nama yang tersedia: `home`, `globe`, `calculator`,
   `list-range`, `arrow-left-right`, `scan-search`, `file-search`,
   `layout-grid`, `layers`, `search`, `network`, `rotate-ccw`, `shield`,
   `git-branch`, `server`, `lock`, `list`, `plug`, dan `settings`. Nama tidak dikenal membuat
   startup gagal dengan pesan jelas (fail-fast). Untuk ikon baru,
   tambahkan glyph outline 24x24 ke registry yang sama agar ukuran dan
   ketebalan stroke sidebar tetap seragam.

3. Buat `router.py` dengan `router = APIRouter()` dan route GET di URL
   meta; POST form bila tool menerima input. Beri `max_length` pada
   semua field form.
4. Taruh logika di `service.py` (atau `service_<nama>.py`) dan template
   `<nama_tool>.html` yang `{% extends "base.html" %}`.
5. Bila tool memicu request eksternal: tambahkan path-nya ke kelompok
   rate limit di `rate_limit.py`, beri deadline total dan batas ukuran
   respons lewat `external_limits.py`, dan jangan pernah resolve
   hostname lewat DNS sistem bila hasilnya harus bebas fake-IP
   (pakai jalur DoH direct yang sudah ada).
6. Tambah test di `tests/`, dan perbarui contract test jumlah tool di
   `tests/test_urgent_foundation.py`.
7. Jalankan suite penuh sebelum push.

## Environment variable

| Variabel | Default | Fungsi |
| --- | --- | --- |
| `NET_TOOL_TRUST_PROXY_HEADERS` | mati | Isi `1` hanya bila aplikasi benar-benar di belakang proxy tepercaya (mis. Cloudflare Tunnel). Rate limit dan My Public IP lalu membaca `CF-Connecting-IP`, fallback entri terakhir `X-Forwarded-For`. HSTS juga hanya dikirim bila skema HTTPS terpercaya. |
| `NET_TOOL_ALLOW_PRIVATE_PROXY` | mati | Isi `1` hanya untuk pengujian Proxy Checker ke proxy LAN di komputer lokal. **Jangan aktifkan di deployment publik**: proxy private/loopback/link-local harus tetap diblokir. |
| `NET_TOOL_RATE_LIMIT_EXTERNAL_PER_MINUTE` | `30` | Batas request/menit/IP untuk tool eksternal biasa. `0` menonaktifkan. |
| `NET_TOOL_RATE_LIMIT_HEAVY_PER_MINUTE` | `10` | Batas request/menit/IP untuk Proxy Checker dan Subdomain Finder. `0` menonaktifkan. |
| `NET_TOOL_EXTERNAL_CONCURRENCY` | `8` | Maksimum request eksternal bersamaan. `0` menonaktifkan. |
| `NET_TOOL_HEAVY_CONCURRENCY` | `4` | Maksimum request berat bersamaan. `0` menonaktifkan. |
| `RENDER` | — | Diisi platform Render; membuat header proxy dipercaya seperti `NET_TOOL_TRUST_PROXY_HEADERS=1`. |

Rate limit dan semaphore masih in-memory per proses. Untuk satu
instance itu cukup; bila nanti memakai beberapa worker/instance,
gunakan shared store (mis. Redis) agar batasnya konsisten.

## Keamanan dan deployment

- Semua respons mendapat security header: Content-Security-Policy,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, Permissions-Policy, COOP, dan CORP.
  CSP masih mengizinkan script/style inline karena template memakainya,
  dan membuka `connect-src` hanya ke `bash.ws` untuk DNS Leak Test.
- HSTS hanya dikirim pada request HTTPS (langsung atau lewat proxy
  tepercaya), tanpa `includeSubDomains`/preload.
- Halaman error tidak membocorkan detail internal: browser menerima
  halaman HTML rapi, klien JSON menerima `{"detail": ..., "status": ...}`.
  Header asli seperti `Allow` (405) dan `Retry-After` (429/503) tetap
  diteruskan.
- `/docs`, `/redoc`, dan `/openapi.json` dimatikan: situs ini bukan API
  publik, dan halaman docs bawaan memuat script CDN.
- Proxy Checker memvalidasi semua IP hasil resolusi hostname proxy dan
  koneksi langsung ke IP tervalidasi (anti DNS rebinding/TOCTOU),
  membatasi ukuran respons, dan tidak menampilkan kembali password
  proxy.
- Request keluar memakai HTTPX `trust_env=False` agar tidak mengikuti
  proxy environment dan tidak terkontaminasi fake-IP DNS sistem.
- Tool Web hanya menghubungi port standar 443 (SSL) atau 80/443
  (HTTP Header). Hostname di-resolve lewat DoH direct, semua IP hasil
  harus unicast global, lalu socket terhubung ke IP tervalidasi dengan
  SNI/Host hostname asli. IP private/non-global, hasil DNS campuran,
  kredensial URL, dan redirect ke target tidak aman diblokir.
- Port Checker hanya melakukan TCP connect check (tanpa banner grabbing,
  payload protokol, atau UDP) ke IP publik tervalidasi hasil DoH direct.
  Per submit maksimal 20 port unik, 4 IP, dan 40 percobaan koneksi;
  target private/non-global dan hasil DNS campuran diblokir, dan tool
  ini masuk rate limit kelompok heavy.
- SSL Certificate Checker memakai `cryptography` untuk membaca detail
  sertifikat leaf, termasuk yang expired/self-signed/mismatch, lalu
  memverifikasi kepercayaan pada handshake terpisah. HTTP Header
  Checker memakai GET HTTP/1.1, membaca header saja dengan cap ukuran,
  mengikuti maksimal lima redirect manual, dan menyamarkan nilai cookie.
- Deployment Render: lihat [docs/render-deployment.md](docs/render-deployment.md).
  Start command dari `Procfile`:
  `uvicorn main:app --host 0.0.0.0 --port $PORT`.

### Di belakang Cloudflare Tunnel (lokal)

Jalankan Uvicorn di `127.0.0.1:8000` dan arahkan public hostname tunnel
ke alamat itu. Set `NET_TOOL_TRUST_PROXY_HEADERS=1` agar rate limit
membaca IP pengunjung asli dari Cloudflare, dan pastikan
`NET_TOOL_ALLOW_PRIVATE_PROXY` tidak aktif saat dibuka publik.

## OpenClash dan fake-IP

Di jaringan OpenClash mode fake-IP, hostname yang harus mendapat IP
asli (mis. hostname connector Cloudflare Tunnel dan endpoint DoH)
perlu dikecualikan dari fake-IP, lalu koneksinya diarahkan ke proxy
group yang sudah ada. Jangan mengandalkan `DIRECT` bila jaringanmu
memang tidak memakainya; arahkan ke grup pilihanmu yang meneruskan ke
koneksi yang ada (mis. grup `Bypass` yang memilih grup proxy utama).

Daftar fake-IP filter ditulis polos, satu domain per baris, di file
custom yang memang dibaca OpenClash
(`custom/openclash_custom_fake_filter.list`), contoh:

```text
#Cloudflare Tunnel
+.v2.argotunnel.com
region1.v2.argotunnel.com
region2.v2.argotunnel.com

#DoH NET-TOOL
+.cloudflare-dns.com
dns.google
+.dns.quad9.net
+.dns.opendns.com
+.dns.adguard-dns.com
```

Rule pengunci jalurnya masuk custom rules, contoh:

```yaml
- DOMAIN-SUFFIX,v2.argotunnel.com,Bypass
- DOMAIN-SUFFIX,cloudflare-dns.com,Bypass
- DOMAIN,dns.google,Bypass
- DOMAIN-SUFFIX,dns.quad9.net,Bypass
- DOMAIN-SUFFIX,dns.opendns.com,Bypass
- DOMAIN-SUFFIX,dns.adguard-dns.com,Bypass
```

Mengedit file saja belum menerapkannya: aktifkan Fake-IP-Filter
(Blacklist Mode), **Save & Apply**, restart OpenClash, Flush DNS, lalu
bersihkan cache DNS di komputer. File config hasil generate jangan
diedit manual karena akan ditimpa. Detail DoH ada di
[docs/openclash-doh-direct.md](docs/openclash-doh-direct.md).

Arsip/config OpenClash berisi secret dan kredensial proxy: jangan
dibagikan ke publik atau diupload ke GitHub.

## Catatan pihak ketiga

- **DNS Leak Test** memakai Bash.ws: browser mengirim probe ke
  subdomain unik `*.bash.ws` agar resolver yang dipakai terlihat, dan
  IP publik serta metadata resolver memang terkirim ke layanan itu,
  seperti semua DNS leak test.
- **My Public IP / Cek IP** mengambil detail ISP/lokasi/ASN dari
  FreeIPAPI (IP global saja; IP private tidak dikirim), dengan RIPEstat
  sebagai cadangan ASN. Lokasi adalah perkiraan database IP dan bisa
  berbeda dari lokasi fisik.
- **WHOIS** memakai RDAP dan RIPEstat; **DNS Lookup/Propagasi** memakai
  lima resolver DoH publik (Cloudflare, Google, Quad9, OpenDNS,
  AdGuard).
