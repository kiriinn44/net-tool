# KTP meta.py | Identitas Cek IP | tools/IP/cek_ip/meta.py
# File apa: Metadata tool Cek IP untuk sidebar dan Home.
# Fungsi: Mendaftarkan nama, URL, grup, induk, ikon, dan urutan tool.
# Route: URL utama /ip/cek-ip, route di router.py.
# Konsep: config.py membaca nilai ini saat scan tool.
# Kalau error: Tool bisa tidak muncul di sidebar atau Home.
# Kapan edit: Ubah identitas atau urutan tool Cek IP.
# File berhubungan: router.py, service.py, cek_ip.html, config.py.
NAMA = "Cek IP"
URL = "/ip/cek-ip"
GROUP = "Tool"
PARENT = "IP"
ICON = "scan-search"
ORDER = 4
