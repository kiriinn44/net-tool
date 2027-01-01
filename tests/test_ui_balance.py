"""Keseimbangan form OpenClash + ikon outline sidebar + cache CSS.

Regresi yang dijaga: CSS lama nyangkut di cache browser membuat kotak
Mode domain tampil native kecil dan timpang dari Nama grup, serta ikon
sidebar campuran emoji/bullet yang ukurannya beda-beda.
"""

import hashlib
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from fastapi.testclient import TestClient

from config import _validate_metadata, scan_tools, style_css_version
from icons import SIDEBAR_ICON_NAMES
from main import app


client = TestClient(app)
CSS = Path("static/style.css").read_text(encoding="utf-8")


def _rule(selector):
    match = re.search(re.escape(selector) + r" \{([^}]*)\}", CSS)
    assert match, f"rule CSS tidak ditemukan: {selector}"
    return match.group(1)


def test_css_cache_busting_hash_isi_di_semua_halaman_base():
    expected = hashlib.sha256(Path("static/style.css").read_bytes()).hexdigest()[:12]
    assert style_css_version() == expected

    for path in ("/", "/proxy/openclash-rule", "/halaman-tidak-ada"):
        halaman = client.get(path, headers={"accept": "text/html"})
        assert f'href="/static/style.css?v={expected}"' in halaman.text, path
        assert 'href="/static/style.css"' not in halaman.text, path


def test_ikon_outline_sidebar_semua_tool_dikenal_dan_seragam():
    sidebar, _ = scan_tools()
    items = [item for group in sidebar for item in group["menus"]]
    assert len(items) == 18
    assert {item["icon"] for item in items} <= SIDEBAR_ICON_NAMES
    assert len({item["icon"] for item in items}) == 18
    assert {
        item["url"]: item["icon"] for item in items
    } == {
        "/subnet": "calculator",
        "/ip/cidr-range": "list-range",
        "/konverter-ip": "arrow-left-right",
        "/ip/cek-ip": "scan-search",
        "/ip/whois": "file-search",
        "/ip/my-ip": "globe",
        "/ip/vlsm-planner": "layout-grid",
        "/ip/cek-cidr": "layers",
        "/ip/port-checker": "plug",
        "/dns/dns-lookup": "search",
        "/dns/dns-propagation": "network",
        "/dns/reverse-dns": "rotate-ccw",
        "/dns/dns-leak": "shield",
        "/dns/subdomain-finder": "git-branch",
        "/proxy/proxy-checker": "server",
        "/proxy/openclash-rule": "settings",
        "/web/ssl-certificate-checker": "lock",
        "/web/http-header-checker": "list",
    }
    for item in items:
        assert str(item["icon_svg"]).startswith(
            '<svg class="sidebar-icon-svg" viewBox="0 0 24 24" '
            'aria-hidden="true" focusable="false">'
        )

    halaman = client.get("/proxy/openclash-rule")
    assert halaman.status_code == 200
    sidebar_html = halaman.text.split('<aside class="sidebar"', 1)[1].split(
        "</aside>", 1
    )[0]
    # Brand globe + toggle panel-left + Home + 18 tool; kategori tidak memakai ikon/bullet.
    assert sidebar_html.count('class="sidebar-icon-svg"') == 21
    assert sidebar_html.count('class="sidebar-icon"') == 19
    for ikon_lama in ("•", "📦", "🛡", "↩", "⌕", "⚙", "🏠", "🌐"):
        assert ikon_lama not in sidebar_html
    assert 'class="menu-home"' in sidebar_html
    assert 'aria-label="OpenClash Rule Generator"' in sidebar_html

    slot = _rule(".sidebar-icon")
    assert "flex: 0 0 22px" in slot
    assert "width: 22px" in slot
    assert "height: 22px" in slot
    assert "color: #94a3b8" in slot

    svg = _rule(".sidebar-icon-svg")
    assert "width: 18px" in svg
    assert "height: 18px" in svg
    assert "fill: none" in svg
    assert "stroke: currentColor" in svg
    assert "stroke-width: 1.8" in svg
    assert "stroke-linecap: round" in svg
    assert "stroke-linejoin: round" in svg


def test_nama_ikon_tidak_dikenal_gagal_jelas():
    meta = SimpleNamespace(
        NAMA="Tool Uji",
        URL="/ip/cek-ip",
        GROUP="Tool",
        PARENT="IP",
        ICON="<script>alert(1)</script>",
        ORDER=1,
    )
    with pytest.raises(ValueError, match="tidak dikenal"):
        _validate_metadata(meta, Path("tools/IP/cek_ip"))


def test_chevron_dan_indentasi_kategori_sejajar_tool():
    summary = _rule(".sidebar details summary")
    assert "display: flex" in summary
    assert "gap: 8px" in summary
    # Label kategori sejajar label tool tanpa bullet/ikon kiri.
    assert "padding: 12px 12px 12px 42px" in summary
    assert "font-size: 12px" in summary
    assert "text-transform: uppercase" in summary

    group_btn = _rule(".sidebar-group-btn")
    assert "gap: 8px" in group_btn
    assert "padding: 10px 12px 10px 42px" in group_btn

    tool = _rule(".sidebar details a")
    assert "gap: 8px" in tool
    assert "padding: 10px 12px" in tool
    # Border aktif tidak menggeser label: selalu ada, transparan saat diam.
    assert "border-left: 2px solid transparent" in tool

    chevron_summary = _rule(".sidebar details summary::after")
    chevron_parent = _rule(".sidebar-arrow")
    for chevron in (chevron_summary, chevron_parent):
        assert "width: 22px" in chevron
        assert "font-size: 18px" in chevron
        assert "color: #94a3b8" in chevron
    assert "transform: rotate(90deg)" in _rule(
        ".sidebar details[open] summary::after"
    )
    assert "transform: rotate(90deg)" in _rule(".sidebar-arrow.rotate")


def test_select_setara_input_dan_form_openclash_dua_kolom_sama_lebar():
    select = _rule(".card select")
    assert "height: 46px" in select
    assert "border: 1px solid #334155" in select
    assert "border-radius: 12px" in select
    assert "appearance: none" in select
    # Ruang kanan cukup untuk panah, teks tidak tertimpa.
    assert "padding: 10px 36px 10px 14px" in select

    options = _rule(".card form.openclash-rule-form .openclash-rule-options")
    assert "grid-template-columns: repeat(2, minmax(0, 1fr))" in options

    assert (
        ".card form.openclash-rule-form .openclash-rule-options select "
        "{ padding-right: 36px; }"
    ) in CSS
    assert "@media (max-width: 640px)" in CSS
    assert (
        ".card form.openclash-rule-form .openclash-rule-options "
        "{ grid-template-columns: minmax(0, 1fr); }"
    ) in CSS


def test_sidebar_toggle_model_a_panel_left_di_header():
    halaman = client.get("/")
    sidebar_html = halaman.text.split('<aside class="sidebar"', 1)[1].split(
        "</aside>", 1
    )[0]
    header = sidebar_html.split('<p class="sidebar-sub">', 1)[0]
    assert 'class="sidebar-toggle"' in header
    assert 'class="sidebar-toggle-icon"' in header
    assert '<rect x="3" y="4" width="18" height="16" rx="3"/>' in header
    assert '<path d="M9 4v16"/>' in header
    assert "☰" not in header
    assert "☷" not in CSS

    header_rule = _rule(".sidebar-header")
    assert "justify-content: flex-start" in header_rule
    assert "padding-bottom" not in header_rule

    toggle = _rule(".sidebar-toggle")
    assert "position: absolute" not in toggle
    assert "margin-left: auto" in toggle
    assert "width: 34px" in toggle
    assert "height: 34px" in toggle
    assert "border: 1px solid #2b3b55" in toggle

    assert "border-right: 1px solid #263449" in _rule(".sidebar")
    assert "margin: 5px 0 24px 28px" in _rule(".sidebar-sub")
    assert "display: none" in _rule(
        ".layout.is-collapsed .sidebar details summary"
    )
    assert "display: none" in _rule(".layout.is-collapsed .sidebar-group-btn")
    rail_group = _rule(".layout.is-collapsed .sidebar-submenu")
    assert "display: block" in rail_group
    assert "border-top: 1px solid #263449" in rail_group


def test_scrollbar_sidebar_tipis_gaya_dashboard():
    sidebar = _rule(".sidebar")
    assert "overflow-y: auto" in sidebar
    # Firefox memakai properti standar; Chromium/WebKit memakai pseudo-element.
    assert "scrollbar-width: thin" in _rule(".sidebar")
    assert "scrollbar-color: #334155 transparent" in _rule(".sidebar")
    assert "width: 6px" in _rule(".sidebar::-webkit-scrollbar")
    assert "background: transparent" in _rule(
        ".sidebar::-webkit-scrollbar-track"
    )
    thumb = _rule(".sidebar::-webkit-scrollbar-thumb")
    assert "border: 1px solid #111c33" in thumb
    assert "border-radius: 999px" in thumb
    assert "background: #334155" in thumb
    assert "background: #475569" in _rule(
        ".sidebar::-webkit-scrollbar-thumb:hover"
    )
