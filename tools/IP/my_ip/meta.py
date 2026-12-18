# KTP meta.py | Identitas My Public IP | tools/IP/my_ip/meta.py
# File apa: Metadata tool My Public IP untuk sidebar dan Home.
# Fungsi: Mendaftarkan nama, URL, grup, induk, ikon, dan urutan tool.
# Route: URL utama /ip/my-ip, route di router.py.
# Konsep: config.py memakai URL ini untuk sidebar dan router.
# Kalau error: Tool bisa tidak muncul di sidebar atau Home.
# Kapan edit: Ubah identitas atau urutan tool My Public IP.
# File berhubungan: router.py, service.py, my_ip.html, config.py.
NAMA = "My Public IP"
URL = "/ip/my-ip"
GROUP = "Tool"
PARENT = "IP"
ICON = "globe"
ORDER = 5
