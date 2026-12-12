# KTP router.py | Route Cek IP | tools/IP/cek_ip/router.py
# File apa: Penghubung halaman Cek IP dengan service dan template.
# Fungsi: Menampilkan form, menerima IP, lalu mengirim hasil analisis ke HTML.
# Route: GET/POST /ip/cek-ip.
# Konsep: Browser -> router.py -> service.py -> cek_ip.html.
# Kalau error: Input salah ditampilkan sebagai pesan di halaman Cek IP.
# Kapan edit: Ubah URL, input form, atau template yang digunakan.
# File berhubungan: service.py, cek_ip.html, meta.py, config.py.
from fastapi import APIRouter, Form, Request
from fastapi.templating import Jinja2Templates

from config import render
from .meta import URL
from .service import cek_ip as analisis_ip

router = APIRouter()
templates = Jinja2Templates(directory=["tools/IP/cek_ip", "templates"])


@router.get(URL)
def halaman(request: Request):
    return render(request, templates, "cek_ip.html", {"hasil": None, "ip": ""})


@router.post(URL)
def cek(request: Request, ip: str = Form(..., max_length=64)):
    try:
        hasil = analisis_ip(ip)
        return render(request, templates, "cek_ip.html", {"hasil": hasil, "ip": ip})
    except ValueError as e:
        return render(
            request,
            templates,
            "cek_ip.html",
            {"hasil": None, "ip": ip, "error": str(e)},
        )
