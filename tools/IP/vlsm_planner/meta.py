# KTP meta.py | Identitas VLSM Planner | tools/IP/vlsm_planner/meta.py
# File apa: Metadata tool VLSM / Subnet Planner.
# Fungsi: Mendaftarkan nama, URL, grup, induk, ikon, dan urutan tool.
# Route: URL utama /ip/vlsm-planner, route di router.py.
# Konsep: config.py memakai URL ini untuk sidebar dan Home.
# Kalau error: Tool bisa tidak muncul di sidebar atau Home.
# Kapan edit: Ubah identitas atau urutan tool VLSM Planner.
# File berhubungan: router.py, service.py, vlsm_planner.html, config.py.
NAMA = "VLSM / Subnet Planner"
URL = "/ip/vlsm-planner"
GROUP = "Tool"
PARENT = "IP"
ICON = "layout-grid"
ORDER = 6
