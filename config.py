# ============================================================================
# KTP FILE
# ============================================================================
# NAMA FILE   : config.py
# LOKASI      : net-tool/config.py (di folder paling luar, sejajar main.py)
# JENIS FILE  : Config / Otak Sidebar + Loader Tool
# BAHASA      : Python (FastAPI)
#
# ----------------------------------------------------------------------------
# FILE INI APA?
# ----------------------------------------------------------------------------
# Ini adalah OTAK-nya NET-TOOL. Tugasnya cuma 2:
#   1. SCAN semua tool yang ada di folder tools/ (baca KTP-nya masing-masing)
#   2. BIKIN SIDEBAR otomatis dari hasil scan itu + ngasih sidebar ke HTML
#
# File ini TIDAK ADA TAMPILAN. Tidak ada HTML, tidak ada form, tidak ada tabel.
# Kalau dibuka di browser, tidak ada apa-apa. Dia hanya dipanggil dari belakang.
#
# ----------------------------------------------------------------------------
# FUNGSINYA APA / KERJANYA BAGAIMANA?
# ----------------------------------------------------------------------------
# Bayangkan kamu punya 20 tool, masing-masing punya folder sendiri.
# Kalau cara lama, kamu harus tulis manual di main.py:
#   from tools.IP.subnet.router import router ...
#   from tools.IP.cek_ip.router import router ...
#   (sampai 20 baris, capek, kalau nambah 1 tool harus edit main.py lagi)
#
# Cara baru pakai file ini:
#   - Kamu cukup bikin folder tool baru + isi meta.py-nya (KTP tool itu)
#   - File ini akan JALAN SENDIRI, muterin folder tools/, baca semua meta.py,
#     terus ngumpulin jadi sidebar + daftar router.
#   - main.py tinggal panggil scan_tools() sekali, langsung dapat semua.
#
# Prinsipnya: TAMBAH TOOL = TAMBAH FOLDER, BUKAN EDIT FILE INI.
# File ini TIDAK PERNAH DIEDIT LAGI setelah jadi, kecuali mau ganti konsep.
#
# ----------------------------------------------------------------------------
# ROUTE-NYA BAGAIMANA?
# ----------------------------------------------------------------------------
# File ini TIDAK PUNYA ROUTE SENDIRI.
# Tidak ada @app.get() atau @router.get() di sini.
# Route-nya ada di masing-masing tool, contoh:
#   tools/IP/subnet/router.py      -> route /subnet, /ip/subnet
#   tools/IP/cek_ip/router.py     -> route /ip/cek-ip
#   tools/IP/cidr_range/router.py -> route /ip/cidr-range
#
# File ini hanya MENGUMPULKAN router-router itu, lalu dikasih ke main.py.
# main.py yang nanti bilang: app.include_router(router_subnet), dll.
#
# ----------------------------------------------------------------------------
# KONSEPNYA BAGAIMANA?
# ----------------------------------------------------------------------------
# Konsepnya: AUTO-SCAN + KTP (meta.py)
#
# Setiap tool WAJIB punya 1 file meta.py yang isinya KTP tool itu:
#   NAMA  = "Subnet Calculator"      <- nama yang muncul di sidebar
#   URL   = "/ip/subnet"             <- kalau diklik di sidebar, ke URL ini
#   GROUP = "Tool"                   <- grup di sidebar (Tool, Lainnya, dll)
#   PARENT= "IP"                     <- induk di sidebar (IP, DNS, Security)
#   ICON  = "🧮"                     <- emoji di depan nama di sidebar
#   ORDER = 1                        <- urutan di sidebar (1 paling atas)
#
# Alur kerjanya:
#   main.py panggil scan_tools()
#     -> scan_tools() muterin tools/**/router.py
#     -> tiap folder dibaca meta.py-nya (KTP-nya)
#     -> dikumpulin per GROUP, diurutin per ORDER
#     -> dibalikin 2 hal: sidebar (buat ditampilin) + routers (buat dijalanin)
#   main.py panggil get_sidebar()
#     -> dipakai di render() biar tiap halaman otomatis punya sidebar
#   router.py tiap tool panggil render()
#     -> render() otomatis nyelipin sidebar ke HTML, jadi tidak perlu
#        tulis sidebar manual di tiap HTML.
#
# ----------------------------------------------------------------------------
# KALAU FILE INI ERROR, APA YANG TERJADI?
# ----------------------------------------------------------------------------
# - Kalau 1 tool error (misal meta.py-nya typo), tool itu di-SKIP doang,
#   tool lain TETAP JALAN. Tidak bikin semua website mati.
#   Error-nya di-print di terminal, jadi ketahuan tool mana yang error.
# - Kalau file ini sendiri error (misal typo di sini), SEMUA tool tidak jalan,
#   karena main.py tidak bisa scan. Jadi file ini jangan diutak-atik sembarangan.
#
# ----------------------------------------------------------------------------
# KAPAN FILE INI DIEDIT?
# ----------------------------------------------------------------------------
# - TAMBAH TOOL BARU? TIDAK PERLU EDIT FILE INI. Cukup bikin folder baru.
# - HAPUS TOOL? TIDAK PERLU EDIT FILE INI. Cukup hapus folder-nya.
# - GANTI NAMA TOOL DI SIDEBAR? EDIT meta.py-nya tool itu, BUKAN file ini.
# - GANTI URUTAN SIDEBAR? EDIT ORDER di meta.py-nya tool itu, BUKAN file ini.
# - GANTI KONSEP SIDEBAR (misal dari 2 level jadi 3 level)?
#   BARU EDIT FILE INI, di fungsi scan_tools() bagian groups.
#
# ----------------------------------------------------------------------------
# FILE YANG BERHUBUNGAN DENGAN FILE INI:
# ----------------------------------------------------------------------------
# - main.py                 -> panggil scan_tools() dari file ini
# - tools/**/meta.py         -> KTP yang dibaca oleh file ini
# - tools/**/router.py       -> router yang dikumpulkan oleh file ini
# - templates/base.html     -> yang menampilkan sidebar hasil dari file ini
# ============================================================================

from pathlib import Path
import importlib
import traceback

# ============================================================================
# FUNGSI 1: scan_tools()
# ----------------------------------------------------------------------------
# APA: Jalanin muterin semua folder di tools/, baca KTP-nya, kumpulin jadi sidebar + routers.
# INPUT: Tidak ada (dia cari sendiri folder tools/)
# OUTPUT: 2 hal -> (sidebar, routers)
#   - sidebar = list grup buat ditampilin di base.html
#     Contoh: [{"grup": "Tool", "menus": [{"nama": "Subnet Calculator", "url": "/ip/subnet", ...}, ...]}]
#   - routers = list router FastAPI buat di-include di main.py
#     Contoh: [router_subnet, router_cek_ip, router_cidr, ...]
# DIPANGGIL DARI: main.py (sekali saat server nyala) + get_sidebar() di bawah
# ROUTE: Tidak punya route, ini cuma pengumpul.
# ============================================================================
def scan_tools():
    """Scan semua folder tools/**/router.py, baca meta.py-nya, balikin grup + router yang jalan."""
    groups = {}  # {"Tool": [tool1, tool2], "Lainnya": [...]} -> dikelompokkan per GROUP
    routers = [] # [router_subnet, router_cek_ip, ...] -> dikumpulin buat main.py

    # Cari semua router.py di dalam tools/, sedalam apapun (IP/subnet, IP/cek_ip, dll)
    # Path("tools").rglob("router.py") = cari router.py di semua sub-folder tools/
    for router_path in sorted(Path("tools").rglob("router.py")):
        tool_dir = router_path.parent  # Contoh: tools/IP/subnet
        meta_path = tool_dir / "meta.py"  # Contoh: tools/IP/subnet/meta.py

        # Kalau nggak ada meta.py, skip (biar nggak error, tapi kasih tau)
        # Artinya: folder ini belum punya KTP, jadi belum dianggap tool.
        if not meta_path.exists():
            print(f"SKIP {tool_dir} - nggak ada meta.py, bikin dulu")
            continue

        try:
            # Baca KTP-nya
            # tools/IP/subnet/meta.py -> jadi tools.IP.subnet.meta (nama modul Python)
            meta_mod = importlib.import_module(f"{'.'.join(tool_dir.parts)}.meta")
            router_mod = importlib.import_module(f"{'.'.join(tool_dir.parts)}.router")

            # Ambil isi KTP-nya. Kalau ada yang kosong, pakai default biar nggak error.
            # getattr(meta, "NAMA", default) = ambil NAMA dari meta.py, kalau nggak ada pakai default.
            info = {
                "nama": getattr(meta_mod, "NAMA", tool_dir.name),
                "url": getattr(meta_mod, "URL", f"/{tool_dir.name}"),
                "group": getattr(meta_mod, "GROUP", "Lainnya"),
                "icon": getattr(meta_mod, "ICON", "📦"),
                "order": getattr(meta_mod, "ORDER", 99),
                "folder": str(tool_dir),
            }
            # Masukin ke grupnya. Contoh: groups["Tool"] = [subnet, cek_ip, ...]
            groups.setdefault(info["group"], []).append(info)
            routers.append(router_mod.router)
            print(f"OK {info['group']} / {info['nama']} jalan")
        except Exception as e:
            # 1 tool error, jangan matiin semua. Skip aja, kasih tau error-nya.
            # Ini kuncinya biar 1 tool rusak tidak bikin semua website mati.
            print(f"SKIP {tool_dir} - error: {e}")
            traceback.print_exc()
            continue

    # Urutin per grup biar rapi: ORDER kecil di atas, terus abjad
    # Contoh: ORDER 1 (Subnet) di atas ORDER 3 (Cek IP)
    sidebar = []
    for group_name in sorted(groups.keys()):
        items = sorted(groups[group_name], key=lambda x: (x["order"], x["nama"]))
        sidebar.append({"grup": group_name, "menus": items})

    return sidebar, routers


# ============================================================================
# FUNGSI 2: get_sidebar()
# ----------------------------------------------------------------------------
# APA: Ambil sidebar-nya doang, tanpa routers. Buat ditampilin di HTML.
# INPUT: Tidak ada
# OUTPUT: sidebar saja. Contoh: [{"grup": "Tool", "menus": [...]}, ...]
# DIPANGGIL DARI: render() di bawah + main.py kalau butuh sidebar saja
# ROUTE: Tidak punya route.
# ============================================================================
def get_sidebar():
    sidebar, _ = scan_tools()
    return sidebar


# ============================================================================
# FUNGSI 3: render()
# ----------------------------------------------------------------------------
# APA: Render HTML + otomatis nyelipin sidebar, biar nggak lupa lagi.
# INPUT:
#   - request = request dari FastAPI (wajib ada di TemplateResponse)
#   - templates = Jinja2Templates (tempat folder templates-nya)
#   - nama_file = nama HTML yang mau ditampilin, contoh "cek_ip.html"
#   - context = data tambahan buat HTML, contoh {"hasil": ..., "error": ...}
# OUTPUT: TemplateResponse yang sudah berisi request + sidebar + context
# DIPANGGIL DARI: Setiap router.py tiap tool, contoh:
#   return render(request, templates, "cek_ip.html", {"hasil": hasil})
# ROUTE: Tidak punya route, ini cuma pembantu render.
# KONSEP: Dulu tiap router harus tulis manual:
#   return templates.TemplateResponse(request, "cek_ip.html", {"request": request, "sidebar": get_sidebar(), ...})
#   Sering lupa nulis sidebar, jadi sidebar hilang. Sekarang cukup panggil render(),
#   sidebar otomatis diselipin di sini, tidak bisa lupa lagi.
# ============================================================================
def render(request, templates, nama_file, context=None):
    """Render template + otomatis nyelipin sidebar, biar nggak lupa lagi."""
    if context is None:
        context = {}
    context["request"] = request
    context["sidebar"] = get_sidebar()  # <- INI KUNCINYA, OTOMATIS
    return templates.TemplateResponse(request, nama_file, context)
