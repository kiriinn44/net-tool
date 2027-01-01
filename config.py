# KTP config.py | Otak Sidebar + Breadcrumb | Lokasi net-tool/config.py
# File apa: Otak NET-TOOL, scan tool + bikin sidebar per GROUP + PARENT + bikin breadcrumb otomatis
# Fungsi: Baca meta.py semua tool, kumpulin jadi sidebar, bikin breadcrumb Tool > IP > NAMA
# Konsep: GROUP = grup gede misal Tool, PARENT = induk misal IP, NAMA = anak misal Konverter IP
# Breadcrumb: Tulisan di atas kotak, misal Tool > IP > Konverter IP. Diambil dari meta.py tool yang lagi dibuka.
# Kalau error: Startup gagal dengan pesan jelas; tool rusak tidak lagi hilang diam-diam.
from pathlib import Path
import hashlib
import importlib
from functools import lru_cache

from fastapi import APIRouter
from fastapi.templating import Jinja2Templates

from icons import SIDEBAR_ICON_NAMES, sidebar_icon_svg


PROJECT_ROOT = Path(__file__).resolve().parent
TOOLS_DIR = PROJECT_ROOT / "tools"
TEMPLATES_DIR = PROJECT_ROOT / "templates"
STATIC_DIR = PROJECT_ROOT / "static"
STYLE_CSS = STATIC_DIR / "style.css"

_style_css_version_cache = {}


def style_css_version():
    """Versi cache-busting CSS dari hash isi file.

    URL /static/style.css?v=<hash> berubah hanya bila isi CSS berubah,
    jadi browser tidak lagi memakai CSS lama setelah update lokal.
    Hash di-cache per (mtime, ukuran) agar render tidak membaca file
    berulang-ulang, tetapi tetap segar bila file diganti saat jalan.
    """
    stat = STYLE_CSS.stat()
    key = (stat.st_mtime_ns, stat.st_size)
    version = _style_css_version_cache.get(key)
    if version is None:
        version = hashlib.sha256(STYLE_CSS.read_bytes()).hexdigest()[:12]
        _style_css_version_cache.clear()
        _style_css_version_cache[key] = version
    return version


def tool_templates(router_file):
    """Template tool + base, selalu relatif ke file router/root project."""
    tool_dir = Path(router_file).resolve().parent
    return Jinja2Templates(directory=[str(tool_dir), str(TEMPLATES_DIR)])


def _validate_metadata(meta_mod, tool_dir):
    required = ("NAMA", "URL", "GROUP", "PARENT", "ICON", "ORDER")
    missing = [name for name in required if not hasattr(meta_mod, name)]
    if missing:
        raise ValueError(
            f"Metadata {tool_dir} tidak lengkap: {', '.join(missing)}"
        )

    nama = meta_mod.NAMA
    url = meta_mod.URL
    group = meta_mod.GROUP
    parent = meta_mod.PARENT
    icon = meta_mod.ICON
    order = meta_mod.ORDER

    for field, value in (
        ("NAMA", nama),
        ("URL", url),
        ("GROUP", group),
        ("PARENT", parent),
        ("ICON", icon),
    ):
        if not isinstance(value, str):
            raise ValueError(f"Metadata {field} {tool_dir} harus berupa teks.")
    if not nama.strip() or not group.strip():
        raise ValueError(f"Metadata NAMA/GROUP {tool_dir} tidak boleh kosong.")
    if icon not in SIDEBAR_ICON_NAMES:
        pilihan = ", ".join(sorted(SIDEBAR_ICON_NAMES))
        raise ValueError(
            f"Metadata ICON {tool_dir} tidak dikenal: {icon!r}. "
            f"Pilih salah satu nama ikon registry: {pilihan}."
        )
    if isinstance(order, bool) or not isinstance(order, int):
        raise ValueError(f"Metadata ORDER {tool_dir} harus berupa bilangan bulat.")

    slug = url.rstrip("/").rsplit("/", 1)[-1].replace("-", "_")
    if (
        not url.startswith("/")
        or url == "/"
        or url.endswith("/")
        or "?" in url
        or "#" in url
        or slug != tool_dir.name
    ):
        raise ValueError(
            f"URL {url!r} harus berakhir dengan slug folder {tool_dir.name!r}"
        )

    return {
        "nama": nama,
        "url": url,
        "group": group,
        "parent": parent,
        "icon": icon,
        "icon_svg": sidebar_icon_svg(icon),
        "order": order,
        "folder": str(tool_dir.relative_to(PROJECT_ROOT)),
        "file": tool_dir.name + ".html",
    }


def _validate_router(router_mod, tool_dir, url):
    router = getattr(router_mod, "router", None)
    if not isinstance(router, APIRouter):
        raise ValueError(f"Router {tool_dir} tidak mempunyai APIRouter bernama router.")

    get_paths = {
        route.path
        for route in router.routes
        if "GET" in (getattr(route, "methods", None) or set())
    }
    if url not in get_paths:
        raise ValueError(
            f"Route GET {url} tidak terdaftar di router {tool_dir}."
        )
    return router


@lru_cache(maxsize=1)
def scan_tools():
    if not TOOLS_DIR.is_dir():
        raise RuntimeError(f"Folder tool tidak ditemukan: {TOOLS_DIR}")

    groups = {}
    routers = []
    seen_urls = {}

    for router_path in sorted(TOOLS_DIR.rglob("router.py")):
        tool_dir = router_path.parent
        meta_path = tool_dir / "meta.py"
        if not meta_path.exists():
            raise RuntimeError(f"Tool {tool_dir} tidak mempunyai meta.py.")

        relative_parts = tool_dir.relative_to(PROJECT_ROOT).parts
        module_prefix = ".".join(relative_parts)
        try:
            meta_mod = importlib.import_module(f"{module_prefix}.meta")
            router_mod = importlib.import_module(f"{module_prefix}.router")
            info = _validate_metadata(meta_mod, tool_dir)
            router = _validate_router(router_mod, tool_dir, info["url"])
        except Exception as error:
            raise RuntimeError(
                f"Gagal memuat tool {tool_dir.relative_to(PROJECT_ROOT)}: {error}"
            ) from error

        if info["url"] in seen_urls:
            raise RuntimeError(
                f"URL tool duplikat {info['url']}: "
                f"{seen_urls[info['url']]} dan {info['folder']}"
            )
        seen_urls[info["url"]] = info["folder"]

        # Sidebar baru diisi setelah metadata dan router terbukti valid,
        # sehingga tidak ada link ke route yang gagal terdaftar.
        groups.setdefault(info["group"], []).append(info)
        routers.append(router)

    if not routers:
        raise RuntimeError(f"Tidak ada tool yang ditemukan di {TOOLS_DIR}.")

    parent_order = {"IP": 0, "DNS": 1, "Proxy": 2, "Web": 3}

    def parent_key(parent_name):
        return (parent_order.get(parent_name, len(parent_order)), parent_name)

    sidebar = []
    for group_name in sorted(groups.keys()):
        items = sorted(
            groups[group_name],
            key=lambda x: (
                parent_key(x.get("parent") or ""),
                x["order"],
                x["nama"],
            ),
        )
        parents = {}
        for item in items:
            parents.setdefault(item.get("parent") or "", []).append(item)
        parent_list = []
        for parent_name in sorted(parents.keys(), key=parent_key):
            parent_list.append({"parent": parent_name, "menus": parents[parent_name]})
        sidebar.append({"grup": group_name, "parents": parent_list, "menus": items})
    return sidebar, routers


def base_context():
    """Context bersama semua halaman yang memakai templates/base.html."""
    return {
        "style_css_version": style_css_version(),
        "home_icon_svg": sidebar_icon_svg("home"),
        "brand_icon_svg": sidebar_icon_svg("globe"),
        "sidebar_toggle_icon_svg": sidebar_icon_svg("panel-left"),
    }


def get_sidebar():
    sidebar, _ = scan_tools()
    return sidebar


def render(request, templates, nama_file, context=None):
    if context is None:
        context = {}
    sidebar = get_sidebar()
    context["request"] = request
    context["sidebar"] = sidebar
    context.update(base_context())
    breadcrumb = "Tool"
    path_saat_ini = request.url.path
    found = None
    for group in sidebar:
        for item in group["menus"]:
            if item.get("url") == path_saat_ini:
                found = item
                break
        if found:
            break
    if not found:
        base = nama_file.replace(".html", "").replace("_", "").replace("-", "").lower()
        for group in sidebar:
            for item in group["menus"]:
                folder_base = (
                    item.get("folder", "")
                    .replace("/", "")
                    .replace("\\", "")
                    .replace("_", "")
                    .replace("-", "")
                    .lower()
                )
                url_base = (
                    item.get("url", "")
                    .replace("/", "")
                    .replace("_", "")
                    .replace("-", "")
                    .lower()
                )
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
