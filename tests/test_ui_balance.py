"""Keseimbangan form OpenClash + bullet sidebar seragam + cache CSS.

Regresi yang dijaga: CSS lama nyangkut di cache browser membuat kotak
Mode domain tampil native kecil dan timpang dari Nama grup, serta ikon
sidebar campuran emoji yang ukurannya beda-beda.
"""

import hashlib
import re
from pathlib import Path

from fastapi.testclient import TestClient

from config import scan_tools, style_css_version
from main import app


client = TestClient(app)
CSS = Path("static/style.css").read_text(encoding="utf-8")
BULLET = '<span class="sidebar-icon" aria-hidden="true">•</span>'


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


def test_bullet_sidebar_seragam_semua_tool_dan_kategori():
    sidebar, _ = scan_tools()
    icons = [item["icon"] for group in sidebar for item in group["menus"]]
    assert len(icons) == 15
    assert set(icons) == {"•"}

    halaman = client.get("/proxy/openclash-rule")
    assert halaman.status_code == 200
    # 15 tool + grup Tool + parent IP/DNS/Proxy memakai bullet yang sama.
    assert halaman.text.count(BULLET) == 19
    for ikon_lama in ("📦", "🛡", "↩", "⌕", "⚙"):
        assert ikon_lama not in halaman.text
    # Home tetap dikenali, di slot ikon yang sama.
    assert '<span class="sidebar-icon" aria-hidden="true">🏠</span>' in halaman.text

    slot = _rule(".sidebar-icon")
    assert "flex: 0 0 22px" in slot
    assert "width: 22px" in slot
    assert "height: 22px" in slot


def test_chevron_dan_indentasi_kategori_sejajar_tool():
    summary = _rule(".sidebar details summary")
    assert "display: flex" in summary
    assert "gap: 8px" in summary
    assert "padding: 12px" in summary

    group_btn = _rule(".sidebar-group-btn")
    assert "gap: 8px" in group_btn
    assert "padding: 10px 12px" in group_btn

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
