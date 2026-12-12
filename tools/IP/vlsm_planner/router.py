# KTP router.py | Route VLSM Planner | tools/IP/vlsm_planner/router.py
# File apa: Penghubung form VLSM dengan service dan template.
# Fungsi: Menampilkan form, menjalankan alokasi, dan meneruskan hasil atau error.
# Route: GET/POST /ip/vlsm-planner.
# Konsep: Browser -> router.py -> service.py -> vlsm_planner.html.
# Kalau error: Input atau kapasitas yang salah tampil sebagai pesan di halaman.
# Kapan edit: Ubah URL, nama input form, atau template yang digunakan.
# File berhubungan: service.py, vlsm_planner.html, meta.py, config.py.
from fastapi import APIRouter, Form, Request
from fastapi.templating import Jinja2Templates

from config import render
from .meta import URL
from .service import rencanakan_vlsm

router = APIRouter()
templates = Jinja2Templates(directory=["tools/IP/vlsm_planner", "templates"])


@router.get(URL)
def halaman(request: Request):
    return render(
        request,
        templates,
        "vlsm_planner.html",
        {"hasil": None, "error": None, "network": "192.168.1.0/24", "kebutuhan": ""},
    )


@router.post(URL)
def hitung(
    request: Request,
    network: str = Form(..., max_length=64),
    kebutuhan: str = Form(..., max_length=4096),
):
    try:
        hasil = rencanakan_vlsm(network, kebutuhan)
        error = None
    except ValueError as e:
        hasil = None
        error = str(e)
    return render(
        request,
        templates,
        "vlsm_planner.html",
        {
            "hasil": hasil,
            "error": error,
            "network": network,
            "kebutuhan": kebutuhan,
        },
    )
