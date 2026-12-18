# ============================================================================
# KTP FILE
# ============================================================================
# NAMA FILE   : main.py
# LOKASI      : net-tool/main.py (di folder paling luar, sejajar config.py)
# JENIS FILE  : Entry Point / Pintu Masuk Website
# BAHASA      : Python (FastAPI)
#
# [STRIPPED 106 bytes]
# FILE INI APA?
# [STRIPPED 106 bytes]
# Ini adalah PINTU MASUK-nya NET-TOOL. File PERTAMA yang dijalankan saat
# server nyala. Kalau kamu ketik di terminal:
#   uvicorn main:app --reload
# Artinya: "Jalankan file main.py, cari variabel app di dalamnya."
#
# File ini TIDAK ADA RUMUS. Tidak ada rumus Subnet, tidak ada rumus Cek IP,
# tidak ada rumus CIDR. Rumus-rumus itu ada di masing-masing tool,
# di tools/IP/*/service.py. File ini cuma ngumpulin + nyalain semuanya.
#
# [STRIPPED 106 bytes]
# FUNGSINYA APA / KERJANYA BAGAIMANA?
# [STRIPPED 106 bytes]
# Tugasnya cuma 4, urut dari atas ke bawah:
#
#   1. BIKIN APP FASTAPI
#      app = FastAPI(title="Net-Tool")
#      Ini bikin website-nya. Tanpa ini, tidak ada website.
#
#   2. DAFTARIN FILE STATIS (CSS)
#      app.mount("/static", ...)
#      Ini biar browser bisa baca file di folder static/, contoh style.css.
#      Kalau ini tidak ada, website jadi polos, tidak ada warna, tidak ada
#      kotak bulat, karena CSS-nya tidak ke-load.
#
#   3. AUTO-LOAD SEMUA TOOL (LEWAT config.py)
#      sidebar, routers = scan_tools()
#      for r in routers: app.include_router(r)
#      Ini yang bikin kamu TIDAK PERLU EDIT main.py kalau nambah tool.
#      scan_tools() dari config.py yang muterin folder tools/, baca KTP-nya,
#      terus balikin daftar router-nya. File ini tinggal include semuanya.
#      Jadi: TAMBAH TOOL = TAMBAH FOLDER, BUKAN EDIT main.py.
#
#   4. BIKIN HALAMAN HOME (/)
#      @app.get("/") -> def index(...)
#      Ini satu-satunya route yang ada DI FILE INI.
#      Route-route lain (misal /ip/subnet, /ip/cek-ip) ada di masing-masing
#      tool, di tools/IP/*/router.py, bukan di sini.
#      Halaman Home ini cuma nampilin index.html (kartu-kartu tool).
#
# [STRIPPED 106 bytes]
# ROUTE-NYA BAGAIMANA?
# [STRIPPED 106 bytes]
# File ini HANYA PUNYA 1 ROUTE SENDIRI:
#   GET /  -> Halaman Home (index.html)
#     - Buka http://127.0.0.1:8000/ -> masuk ke sini
#     - Isinya: daftar semua tool (kartu-kartu) + sidebar
#
# Route lain TIDAK ADA di sini, tapi di-load otomatis dari sini:
#   GET /ip/subnet      -> ada di tools/IP/subnet/router.py
#   GET /ip/konverter-ip-> ada di tools/IP/konverter_ip/router.py
#   GET /ip/cek-ip      -> ada di tools/IP/cek_ip/router.py
#   GET /ip/cidr-range  -> ada di tools/IP/cidr_range/router.py
#   ... dan seterusnya, sebanyak tool yang ada di folder tools/
#
# Cara load-nya:
#   scan_tools() dari config.py -> balikin list routers
#   for r in routers: app.include_router(r) -> semua route itu didaftarin ke app
#
# Jadi kalau kamu buka /ip/cek-ip dan muncul 404, itu BUKAN salah main.py,
# tapi salah di tools/IP/cek_ip/router.py-nya (route-nya typo / tidak ke-load).
#
# [STRIPPED 106 bytes]
# KONSEPNYA BAGAIMANA?
# [STRIPPED 106 bytes]
# Konsepnya: ENTRY POINT + AUTO-SCAN, JANGAN DIEDIT KALAU NAMBAH FITUR.
#
# Cara lama (yang bikin capek):
#   - Nambah 1 tool -> buka main.py -> tulis manual:
#     from tools.IP.cek_ip.router import router ...
#     app.include_router(router)
#   - Kalau tool-nya 20, main.py jadi 40 baris import doang.
#   - Kalau 1 import typo, semua website mati.
#
# Cara baru (yang dipakai file ini):
#   - Nambah 1 tool -> cukup bikin folder baru + isi meta.py-nya.
#   - main.py tidak disentuh sama sekali.
#   - scan_tools() yang akan nemuin tool baru itu sendiri.
#
# Prinsipnya: main.py itu seperti STOPKONTAK. Kamu tidak ganti stopkontak
# tiap kali beli alat elektronik baru. Kamu cukup colokin alat baru-nya.
# Folder tool baru = alat elektronik baru. main.py = stopkontaknya.
#
# [STRIPPED 106 bytes]
# KALAU FILE INI ERROR, APA YANG TERJADI?
# [STRIPPED 106 bytes]
# - Kalau file ini error (misal typo di import), WEBSITE TIDAK NYALA SAMA SEKALI.
#   Karena ini file pertama yang dijalankan. Terminal akan langsung error
#   saat ketik uvicorn main:app --reload.
# - Kalau 1 tool error, website TETAP NYALA, tool itu di-skip doang.
#   Karena scan_tools() di config.py sudah pakai try/except per tool.
#   Jadi bedakan: error di main.py = fatal, error di 1 tool = di-skip saja.
#
# [STRIPPED 106 bytes]
# KAPAN FILE INI DIEDIT?
# [STRIPPED 106 bytes]
# - TAMBAH TOOL BARU? JANGAN EDIT FILE INI. Cukup bikin folder baru.
# - HAPUS TOOL? JANGAN EDIT FILE INI. Cukup hapus folder-nya.
# - GANTI NAMA TOOL DI SIDEBAR? EDIT meta.py-nya tool itu, BUKAN file ini.
# - GANTI TAMPILAN HOME? EDIT templates/index.html, BUKAN file ini.
# - GANTI WARNA / CSS? EDIT static/style.css, BUKAN file ini.
# - MAU NAMBAH ROUTE BARU YANG BUKAN TOOL? (misal /about, /kontak)
#   BARU EDIT FILE INI, tambahkan @app.get("/about") di bawah.
# - MAU GANTI JUDUL WEBSITE DI TAB BROWSER? EDIT DI SINI:
#   app = FastAPI(title="Net-Tool") -> ganti "Net-Tool" jadi nama baru.
#
# [STRIPPED 106 bytes]
# FILE YANG BERHUBUNGAN DENGAN FILE INI:
# [STRIPPED 106 bytes]
# - config.py               -> scan_tools() dari sini yang dipakai file ini
# - templates/index.html    -> HTML yang ditampilin oleh route / di file ini
# - static/style.css        -> CSS yang di-load lewat app.mount("/static")
# - tools/**/router.py       -> router-router yang di-load otomatis oleh file ini
# - tools/**/meta.py         -> KTP yang dibaca oleh scan_tools() buat file ini
# ============================================================================

# ============================================================================
# BAGIAN 1: IMPORT - NGAMBIL ALAT-ALAT YANG DIBUTUHKAN
# ============================================================================
# FastAPI = bikin website-nya
# Request = data request dari browser (dipakai di route /)
# StaticFiles = buat nyajiin file statis (CSS, gambar) dari folder static/
# Jinja2Templates = buat render HTML dari folder templates/
# scan_tools = dari config.py, buat scan semua tool otomatis
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from config import STATIC_DIR, TEMPLATES_DIR, scan_tools, style_css_version
from errors import register_error_handlers
from rate_limit import ExternalToolRateLimitMiddleware
from security_headers import SecurityHeadersMiddleware

# ============================================================================
# BAGIAN 2: BIKIN APP + DAFTARIN FOLDER STATIC + TEMPLATES
# [STRIPPED 106 bytes]
# APA: Bikin website-nya + kasih tau di mana folder CSS dan HTML-nya.
# - app = FastAPI(title="Net-Tool")
#   title ini yang muncul di judul tab browser + di docs FastAPI (/docs).
#   Ganti "Net-Tool" kalau mau ganti nama website.
# - app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
#   Artinya: kalau browser minta /static/style.css, ambilkan file
#   static/style.css dari laptop. Tanpa ini, CSS tidak ke-load, website polos.
# - templates = Jinja2Templates(directory=TEMPLATES_DIR)
#   Artinya: semua HTML ada di folder templates/. Kalau mau render
#   index.html, cari di folder templates/index.html.
# ============================================================================
# docs/redoc/openapi dimatikan: situs ini untuk pengunjung, bukan API
# publik, dan halaman docs bawaan memuat script CDN yang akan ditolak
# CSP security header. Route tool tetap jalan seperti biasa.
app = FastAPI(
    title="Net-Tool", docs_url=None, redoc_url=None, openapi_url=None
)
# Urutan penting: middleware terakhir yang ditambah adalah yang paling
# luar. Security header dipasang setelah rate limit agar respons
# 429/503 dari rate limit ikut mendapat security header.
app.add_middleware(ExternalToolRateLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
register_error_handlers(app)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
templates = Jinja2Templates(directory=TEMPLATES_DIR)

# ============================================================================
# BAGIAN 3: AUTO-LOAD SEMUA ROUTER TOOL
# [STRIPPED 106 bytes]
# APA: Scan semua tool, terus daftarin route-nya ke app.
# CARA KERJA:
#   sidebar, routers = scan_tools()
#     -> scan_tools() dari config.py muterin folder tools/, baca meta.py-nya,
#        balikin (sidebar, routers). sidebar disimpan buat nanti, routers
#        dipakai buat di-include di bawah.
#   for r in routers: app.include_router(r)
#     -> Tiap router yang ketemu (misal router Subnet, router Cek IP),
#        didaftarin ke app, jadi route-nya (/ip/subnet, /ip/cek-ip, dll)
#        bisa dibuka di browser.
# KONSEP: JANGAN DITAMBAH MANUAL DI SINI KALAU NAMBAH TOOL.
#   Nambah tool = bikin folder baru, scan_tools() yang akan nemuin sendiri.
#   Kalau kamu tulis manual app.include_router() di sini, nanti dobel.
# KALAU ERROR: scan_tools() gagal cepat bila ada tool rusak.
# ============================================================================
# Auto-load semua router; tool rusak membuat startup gagal dengan pesan jelas.
# Semua tool, termasuk DNS, cukup didaftarkan lewat scan_tools().
sidebar, routers = scan_tools()
for r in routers:
    app.include_router(r)

# ============================================================================
# BAGIAN 4: ROUTE HOME - SATU-SATUNYA ROUTE YANG ADA DI FILE INI
# [STRIPPED 106 bytes]
# ROUTE: GET /  (Halaman Home)
# URL: http://127.0.0.1:8000/  -> masuk ke sini
# APA: Nampilin halaman Home (templates/index.html) yang isinya kartu-kartu tool.
# CARA KERJA:
#   sidebar, _ = scan_tools()
#     -> Sidebar hasil scan saat startup dipakai di halaman Home.
#        Scanner memakai cache yang sama dengan pemuatan router.
#   semua_tool = [item for g in sidebar for item in g["menus"]]
#     -> sidebar itu bentuknya: [{"grup": "Tool", "menus": [tool1, tool2]}, ...]
#        Kode ini nge-flatten jadi 1 list datar: [tool1, tool2, ...]
#        Biar di index.html gampang di-loop: {% for t in tools %} kartu {% endfor %}
#        Tanpa nge-flatten, di index.html harus loop 2x (grup dulu, baru tool).
#   return templates.TemplateResponse(...)
#     -> Kirim ke browser: HTML index.html + data {request, sidebar, tools}
#     - request: wajib ada di TemplateResponse FastAPI
#     - sidebar: buat nampilin sidebar kiri di Home
#     - tools: buat nampilin kartu-kartu tool di tengah Home
# FILE HTML-NYA: templates/index.html (edit tampilan Home di sana, bukan di sini)
# ============================================================================
@app.get("/")
def index(request: Request):
    semua_tool = [item for g in sidebar for item in g["menus"]]
    return templates.TemplateResponse(request, "index.html", {"request": request, "sidebar": sidebar, "tools": semua_tool, "style_css_version": style_css_version()})


# ============================================================================
# BAGIAN 5: HEALTH CHECK - BUAT MONITORING, BUKAN TOOL
# ============================================================================
# ROUTE: GET /health
# APA: Jawaban JSON ringan {"status": "ok", "tools": <jumlah tool>} untuk
#   monitoring/uptime checker. Tidak memicu request eksternal, tidak
#   kena rate limit tool eksternal, dan tidak membocorkan env/path.
#   Jumlah tool membuktikan auto-discovery berhasil memuat tool.
# ============================================================================
@app.get("/health", include_in_schema=False)
def health():
    jumlah_tool = sum(len(group["menus"]) for group in sidebar)
    return JSONResponse(
        {"status": "ok", "tools": jumlah_tool},
        headers={"Cache-Control": "no-store"},
    )
