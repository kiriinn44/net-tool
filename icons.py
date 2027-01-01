"""Registry ikon outline sidebar NET-TOOL.

Meta tool hanya menyebut nama ikon, misalnya ``ICON = "search"``.
SVG-nya digambar dari konstanta lokal di file ini, bukan dari string
meta mentah dan bukan dari CDN/font eksternal. Semua ikon memakai
keluarga visual yang sama: viewBox 24x24, tampil 18x18 di slot 22x22,
stroke ``currentColor`` 1.8, fill none, ujung dan join bulat.
"""

from markupsafe import Markup


_ICON_BODIES = {
    "home": (
        '<path d="m3 10 9-7 9 7v10a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z"/>'
    ),
    "globe": (
        '<circle cx="12" cy="12" r="9"/>'
        '<path d="M3 12h18"/>'
        '<path d="M12 3a15 15 0 0 1 0 18"/>'
        '<path d="M12 3a15 15 0 0 0 0 18"/>'
    ),
    "calculator": (
        '<rect x="5" y="3" width="14" height="18" rx="2"/>'
        '<path d="M8 7h8"/>'
        '<path d="M8 12h.01M12 12h.01M16 12h.01M8 16h.01M12 16h.01M16 16h.01"/>'
    ),
    "list-range": (
        '<path d="M9 6h11M9 12h11M9 18h11"/>'
        '<path d="M4 4v16"/>'
        '<path d="m2.5 6 1.5-2 1.5 2M2.5 18 4 20l1.5-2"/>'
    ),
    "arrow-left-right": (
        '<path d="M4 7h15"/>'
        '<path d="m15 3 4 4-4 4"/>'
        '<path d="M20 17H5"/>'
        '<path d="m9 13-4 4 4 4"/>'
    ),
    "scan-search": (
        '<path d="M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3'
        'M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3"/>'
        '<circle cx="11" cy="11" r="4"/>'
        '<path d="m14 14 3 3"/>'
    ),
    "file-search": (
        '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/>'
        '<path d="M14 3v5h5"/>'
        '<circle cx="11" cy="14" r="3"/>'
        '<path d="m13.2 16.2 2.3 2.3"/>'
    ),
    "layout-grid": (
        '<rect x="4" y="4" width="7" height="7" rx="1.5"/>'
        '<rect x="13" y="4" width="7" height="7" rx="1.5"/>'
        '<rect x="4" y="13" width="7" height="7" rx="1.5"/>'
        '<rect x="13" y="13" width="7" height="7" rx="1.5"/>'
    ),
    "layers": (
        '<path d="m12 3 9 5-9 5-9-5z"/>'
        '<path d="m3 13 9 5 9-5"/>'
    ),
    "search": (
        '<circle cx="11" cy="11" r="7"/>'
        '<path d="m16.5 16.5 4.5 4.5"/>'
    ),
    "network": (
        '<circle cx="12" cy="5" r="2.5"/>'
        '<circle cx="5" cy="19" r="2.5"/>'
        '<circle cx="19" cy="19" r="2.5"/>'
        '<path d="M10.8 7.2 6.2 16.8M13.2 7.2l4.6 9.6M7.5 19h9"/>'
    ),
    "rotate-ccw": (
        '<path d="M3 12a9 9 0 1 0 3-6.7"/>'
        '<path d="M3 4v5h5"/>'
    ),
    "shield": (
        '<path d="M12 3l7 3v5c0 4.6-3 8.4-7 10-4-1.6-7-5.4-7-10V6z"/>'
        '<path d="m9 12 2 2 4-4"/>'
    ),
    "git-branch": (
        '<circle cx="6" cy="5" r="2.5"/>'
        '<circle cx="6" cy="19" r="2.5"/>'
        '<circle cx="18" cy="7" r="2.5"/>'
        '<path d="M6 7.5v9"/>'
        '<path d="M18 9.5c0 5-7 3.5-10 6"/>'
    ),
    "server": (
        '<rect x="4" y="4" width="16" height="7" rx="2"/>'
        '<rect x="4" y="13" width="16" height="7" rx="2"/>'
        '<path d="M7 7.5h.01M7 16.5h.01"/>'
    ),
    "lock": (
        '<rect x="5" y="10" width="14" height="10" rx="2"/>'
        '<path d="M8 10V7a4 4 0 0 1 8 0v3"/>'
        '<path d="M12 14v2"/>'
    ),
    "list": (
        '<path d="M9 6h11M9 12h11M9 18h11"/>'
        '<path d="M4 6h.01M4 12h.01M4 18h.01"/>'
    ),
    "plug": (
        '<path d="M9 2v5M15 2v5"/>'
        '<path d="M6 7h12v4a6 6 0 0 1-12 0z"/>'
        '<path d="M12 17v5"/>'
    ),
    "panel-left": (
        '<rect x="3" y="4" width="18" height="16" rx="3"/>'
        '<path d="M9 4v16"/>'
    ),
    "settings": (
        '<circle cx="12" cy="12" r="3"/>'
        '<path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3'
        'M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1'
        'M18.7 5.3l-2.1 2.1M7.4 16.6l-2.1 2.1"/>'
    ),
}

SIDEBAR_ICON_NAMES = frozenset(_ICON_BODIES)


def sidebar_icon_svg(name):
    """SVG inline aman untuk nama ikon yang sudah dikenal registry."""
    body = _ICON_BODIES[name]
    return Markup(
        '<svg class="sidebar-icon-svg" viewBox="0 0 24 24" '
        'aria-hidden="true" focusable="false">'
        f"{body}</svg>"
    )
