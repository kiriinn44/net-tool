# KTP router.py | Route Cek IP / CIDR | tools/IP/cek_cidr/router.py
# File apa: Penghubung form pemeriksaan CIDR dengan service dan template.
# Fungsi: Mengirim IP dan daftar CIDR ke service lalu menampilkan hasil/error.
# Route: GET/POST /ip/cek-cidr.
# Konsep: Browser -> router.py -> service.py -> cek_cidr.html.
# Kalau error: Pesan validasi ditampilkan tanpa mematikan tool lain.
# Kapan edit: Ubah URL, input form, atau template yang digunakan.
# File berhubungan: service.py, cek_cidr.html, meta.py, config.py.
from fastapi import APIRouter, Form, Request
from fastapi.templating import Jinja2Templates

from config import render
from .meta import URL
from .service import cek_ip_dan_overlap

router = APIRouter()
templates = Jinja2Templates(directory=["tools/IP/cek_cidr", "templates"])


@router.get(URL)
def halaman(request: Request):
    return render(
        request,
        templates,
        "cek_cidr.html",
        {"hasil": None, "error": None, "ip": "", "daftar_cidr": ""},
    )


@router.post(URL)
def cek(
    request: Request,
    ip: str = Form(..., max_length=64),
    daftar_cidr: str = Form(..., max_length=4096),
):
    try:
        hasil = cek_ip_dan_overlap(ip, daftar_cidr)
        error = None
    except ValueError as e:
        hasil = None
        error = str(e)
    return render(
        request,
        templates,
        "cek_cidr.html",
        {
            "hasil": hasil,
            "error": error,
            "ip": ip,
            "daftar_cidr": daftar_cidr,
        },
    )
