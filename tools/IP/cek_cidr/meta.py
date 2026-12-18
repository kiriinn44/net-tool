# KTP meta.py | Identitas Cek IP / CIDR | tools/IP/cek_cidr/meta.py
# File apa: Metadata tool pemeriksaan IP dalam CIDR dan overlap.
# Fungsi: Mendaftarkan nama, URL, grup, induk, ikon, dan urutan tool.
# Route: URL utama /ip/cek-cidr, route di router.py.
# Konsep: config.py memakai URL ini untuk sidebar dan Home.
# Kalau error: Tool bisa tidak muncul di sidebar atau Home.
# Kapan edit: Ubah identitas atau urutan tool ini.
# File berhubungan: router.py, service.py, cek_cidr.html, config.py.
NAMA = "Cek IP / CIDR Overlap"
URL = "/ip/cek-cidr"
GROUP = "Tool"
PARENT = "IP"
ICON = "layers"
ORDER = 7
