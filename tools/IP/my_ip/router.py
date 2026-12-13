# KTP router.py | Route My Public IP | tools/IP/my_ip/router.py
# File apa: Route yang mengirim header dan remote address ke service.
# Fungsi: Menampilkan IP pengguna, versi IP, dan klasifikasinya.
# Route: GET /ip/my-ip.
# Konsep: Request -> router.py -> service.py -> my_ip.html.
# Kalau error: Halaman memberi tahu jika IP tidak bisa dideteksi.
# Kapan edit: Ubah URL atau data request yang diteruskan ke service.
# File berhubungan: service.py, my_ip.html, meta.py, config.py.
from fastapi import APIRouter, Request

from config import render, tool_templates
from .meta import URL
from .service import info_ip_pengguna

router = APIRouter()
templates = tool_templates(__file__)


@router.get(URL)
def halaman(request: Request):
    remote_addr = request.client.host if request.client else None
    hasil = info_ip_pengguna(request.headers, remote_addr)
    return render(request, templates, "my_ip.html", {"hasil": hasil})
