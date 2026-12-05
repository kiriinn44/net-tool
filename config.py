# KTP config.py | Otak Sidebar + Breadcrumb | Lokasi net-tool/config.py
# File apa: Otak NET-TOOL, scan tool + bikin sidebar per GROUP + PARENT + bikin breadcrumb otomatis
# Fungsi: Baca meta.py semua tool, kumpulin jadi sidebar, bikin breadcrumb Tool > IP > NAMA
# Konsep: GROUP = grup gede misal Tool, PARENT = induk misal IP, NAMA = anak misal Konverter IP
# Breadcrumb: Tulisan di atas kotak, misal Tool > IP > Konverter IP. Diambil dari meta.py tool yang lagi dibuka.
# Fix: Sidebar dikelompokin GROUP lalu PARENT, jadi IP muncul di sidebar. Breadcrumb dicari pakai URL + fallback nama file, jadi URL lama /konverter-ip tetap ketemu.
# Kalau error: 1 tool error di-skip doang, tool lain tetap jalan.
from pathlib import Path
import importlib
import traceback
from functools import lru_cache


@lru_cache(maxsize=1)
def scan_tools():
    groups = {}
    routers = []
    for router_path in sorted(Path("tools").rglob("router.py")):
        tool_dir = router_path.parent
        meta_path = tool_dir / "meta.py"
        if not meta_path.exists():
            print(f"SKIP {tool_dir} - nggak ada meta.py")
            continue
        try:
            meta_mod = importlib.import_module(f"{'.'.join(tool_dir.parts)}.meta")
            router_mod = importlib.import_module(f"{'.'.join(tool_dir.parts)}.router")
            url = getattr(meta_mod, "URL", f"/{tool_dir.name}")
            slug = url.rstrip("/").rsplit("/", 1)[-1].replace("-", "_")
            if not url.startswith("/") or url.endswith("/") or slug != tool_dir.name:
                raise ValueError(
                    f"URL {url!r} harus berakhir dengan slug folder {tool_dir.name!r}"
                )
            info = {
                "nama": getattr(meta_mod, "NAMA", tool_dir.name),
                "url": url,
                "group": getattr(meta_mod, "GROUP", "Lainnya"),
                "parent": getattr(meta_mod, "PARENT", ""),
                "icon": getattr(meta_mod, "ICON", "📦"),
                "order": getattr(meta_mod, "ORDER", 99),
                "folder": str(tool_dir),
                "file": tool_dir.name + ".html",
            }
            groups.setdefault(info["group"], []).append(info)
            routers.append(router_mod.router)
            print(f"OK {info['group']} / {info['parent']} / {info['nama']} jalan")
        except Exception as e:
            print(f"SKIP {tool_dir} - error: {e}")
            traceback.print_exc()
            continue
    sidebar = []
    for group_name in sorted(groups.keys()):
        items = sorted(groups[group_name], key=lambda x: (x["order"], x["nama"]))
        # Kelompokin per PARENT di dalam GROUP, biar IP muncul di sidebar
        parents = {}
        for it in items:
            parents.setdefault(it.get("parent") or "", []).append(it)
        # Urutan parent: IP dulu, sisanya abjad
        parent_list = []
        for parent_name in sorted(parents.keys(), key=lambda p: (0 if p == "IP" else 1, p)):
            parent_list.append({"parent": parent_name, "menus": parents[parent_name]})
        sidebar.append({"grup": group_name, "parents": parent_list, "menus": items})
    return sidebar, routers
def get_sidebar():
    sidebar, _ = scan_tools()
    return sidebar
def render(request, templates, nama_file, context=None):
    if context is None:
        context = {}
    sidebar = get_sidebar()
    context["request"] = request
    context["sidebar"] = sidebar
    # Bikin breadcrumb: cari pakai URL dulu, kalau tidak ketemu cari pakai nama file (buat URL lama /konverter-ip)
    breadcrumb = "Tool"
    path_saat_ini = request.url.path
    found = None
    for g in sidebar:
        for item in g["menus"]:
            if item.get("url") == path_saat_ini:
                found = item
                break
        if found:
            break
    if not found:
        # Fallback: nama_file misal konverter_ip.html, cari yang folder-nya mirip
        base = nama_file.replace(".html", "").replace("_", "").replace("-", "").lower()
        for g in sidebar:
            for item in g["menus"]:
                folder_base = item.get("folder", "").replace("/", "").replace("_", "").replace("-", "").lower()
                url_base = item.get("url", "").replace("/", "").replace("_", "").replace("-", "").lower()
                if base in folder_base or base in url_base or url_base in base:
                    found = item
                    break
            if found:
                break
    if found:
        if found.get("parent"):
            breadcrumb = f"{found['group']} > {found['parent']} > {found['nama']}"
        else:
            breadcrumb = f"{found['group']} > {found['nama']}"
    context["breadcrumb"] = breadcrumb
    return templates.TemplateResponse(request, nama_file, context)
