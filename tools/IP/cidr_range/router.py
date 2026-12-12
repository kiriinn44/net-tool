# tools/IP/cidr_range/router.py
from fastapi import APIRouter, Request, Form
from fastapi.templating import Jinja2Templates
from .service import range_ke_cidr
from .meta import URL
from config import render

router = APIRouter()
templates = Jinja2Templates(directory=["tools/IP/cidr_range", "templates"])

@router.get(URL)
def cidr_halaman(request: Request):
    return render(request, templates, "cidr_range.html", {"hasil": None, "error": None, "ip_awal": "", "ip_akhir": ""})

@router.post(URL)
def cidr_hitung(request: Request, ip_awal: str = Form(..., max_length=64), ip_akhir: str = Form(..., max_length=64)):
    try:
        hasil = range_ke_cidr(ip_awal, ip_akhir)
        return render(request, templates, "cidr_range.html", {"hasil": hasil, "error": None, "ip_awal": ip_awal, "ip_akhir": ip_akhir})
    except Exception as e:
        return render(request, templates, "cidr_range.html", {"hasil": None, "error": f"Tidak bisa dihitung: {e}. Contoh: 192.168.1.0 sampai 192.168.1.255", "ip_awal": ip_awal, "ip_akhir": ip_akhir})
