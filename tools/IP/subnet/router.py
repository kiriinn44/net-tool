# KTP router.py | Subnet | Lokasi tools/IP/subnet/router.py
# File apa: Pengatur jalan / route Subnet, yang nyambungin browser ke rumus ke HTML
# Fungsi: Terima input dari form, lempar ke service.py buat dihitung, balikin hasilnya ke subnet.html
# Route: GET /subnet = buka halaman kosong, POST /subnet = hitung setelah klik tombol
# Konsep: Browser -> router.py -> service.py -> router.py -> subnet.html -> browser
# Kalau error: Halaman Subnet saja yang error, tool lain tetap jalan
# Kapan edit: Mau ganti URL, ganti nama input form, ganti nama HTML yang ditampilin, edit sini. Mau ganti rumus, edit service.py, bukan sini
# File berhubungan: service.py (rumusnya), subnet.html (tampilannya), config.py (render + sidebar), meta.py (KTP tool ini)

# Import: APIRouter = bikin router, Request = request browser, Form = ambil data dari form HTML
# Jinja2Templates = buat cari file HTML, hitung_subnet = rumus dari service.py, render = dari config.py biar sidebar otomatis
from fastapi import APIRouter, Request, Form
from fastapi.templating import Jinja2Templates
from .service import hitung_subnet
from .meta import URL
from config import render

# router: Wadah route Subnet. Nanti didaftarin ke main.py lewat scan_tools di config.py
router = APIRouter()
# templates: Kasih tau HTML Subnet ada di mana. Cari dulu di tools/IP/subnet, kalau tidak ketemu cari di templates
templates = Jinja2Templates(directory=["tools/IP/subnet", "templates"])

# Route 1: GET /subnet = Buka halaman Subnet pertama kali, form masih kosong, hasil None
@router.get(URL)
def halaman(request: Request):
    # render: Tampilin subnet.html + sidebar otomatis + hasil kosong
    return render(request, templates, "subnet.html", {"hasil": None})

# Route 2: POST /subnet = Setelah klik tombol Hitung di form, data form dikirim ke sini
# cidr: Ambil input dari form yang name="cidr", wajib diisi, kalau kosong error
@router.post(URL)
def hitung(request: Request, cidr: str = Form(..., max_length=64)):
    try:
        # Lempar input ke rumus di service.py, simpan hasilnya
        hasil = hitung_subnet(cidr)
    except Exception as e:
        # Kalau rumus error, misal IP tidak valid, jangan bikin website mati, tampilkan pesan error di HTML
        hasil = {"error": str(e)}
    # Balikin ke subnet.html lagi, tapi sekarang hasil sudah ada isinya, jadi tabel muncul
    return render(request, templates, "subnet.html", {"hasil": hasil})
