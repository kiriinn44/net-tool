# KTP router.py | WHOIS | Lokasi tools/IP/whois/router.py
# File apa: Pengatur jalan / route WHOIS, yang nyambungin browser ke rumus ke HTML
# Fungsi: Terima input dari form, lempar ke service_whois.py buat dicek, balikin hasilnya ke whois.html
# Route: GET /ip/whois = buka halaman kosong, POST /ip/whois = cek setelah klik tombol
# Konsep: Browser -> router.py -> service_whois.py -> router.py -> whois.html -> browser
# Kalau error: Halaman WHOIS saja yang error, tool lain tetap jalan
# Kapan edit: Mau ganti URL, ganti nama input form, ganti nama HTML yang ditampilin, edit sini. Mau ganti rumus, edit service_whois.py, bukan sini
# File berhubungan: service_whois.py (rumusnya), whois.html (tampilannya), config.py (render + sidebar), meta.py (KTP tool ini)

# Import: APIRouter = bikin router, Request = request browser, Form = ambil data dari form HTML
# Jinja2Templates = buat cari file HTML, cek_input = rumus dari service_whois.py, render = dari config.py biar sidebar otomatis
from fastapi import APIRouter, Request, Form
from fastapi.templating import Jinja2Templates
from .service_whois import cek_input
from .meta import URL
from config import render

# router: Wadah route WHOIS. Nanti didaftarin ke main.py lewat scan_tools di config.py
router = APIRouter()
# templates: Kasih tau HTML WHOIS ada di mana. Cari dulu di tools/IP/whois, kalau tidak ketemu cari di templates
# Ini kuncinya biar 1 tool 1 folder tetap jalan, HTML-nya tetap di folder WHOIS, tidak perlu pindah ke templates/
templates = Jinja2Templates(directory=["tools/IP/whois", "templates"])

# Route 1: GET /ip/whois = Buka halaman WHOIS pertama kali, form masih kosong
@router.get(URL)
def halaman(request: Request):
    # render: Tampilin whois.html + sidebar otomatis + hasil kosong
    # Urutan render HARUS: render(request, templates, "whois.html", {...}) - 4 parameter, jangan kebalik!
    return render(request, templates, "whois.html", {"hasil": None, "target": ""})

# Route 2: POST /ip/whois = Setelah klik tombol Cek WHOIS di form, data form dikirim ke sini
@router.post(URL)
def cek(request: Request, target: str = Form(..., max_length=253)):
    try:
        # Lempar input ke rumus di service_whois.py, simpan hasilnya
        hasil = cek_input(target)
        return render(request, templates, "whois.html", {"hasil": hasil, "target": target})
    except Exception as e:
        # Kalau rumus error, misal IP tidak valid / RDAP tidak ketemu, jangan bikin website mati, tampilkan pesan error di HTML
        pesan = str(e)
        if "RDAP domain" not in pesan:
            if "404" in pesan or "Not Found" in pesan:
                pesan = f"'{target}' tidak ketemu di RDAP. Cek lagi ketikannya, atau IP itu memang tidak ada."
            elif "timed out" in pesan.lower() or "urlopen" in pesan.lower():
                pesan = "Tidak bisa nyambung ke rdap.org. Cek internet lu, terus coba lagi."
        return render(request, templates, "whois.html", {"hasil": None, "target": target, "error": pesan})
