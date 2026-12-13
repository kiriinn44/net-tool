from fastapi import APIRouter, Request, Form
from .service import konversi
from .meta import URL
from config import render, tool_templates

router = APIRouter()
templates = tool_templates(__file__)

@router.get(URL)
def halaman(request: Request):
    return render(request, templates, "konverter_ip.html", {"hasil": None})

@router.post(URL)
def hitung(request: Request, ip: str = Form(..., max_length=64)):
    try:
        hasil = konversi(ip)
    except Exception as e:
        hasil = {"error": str(e)}
    return render(request, templates, "konverter_ip.html", {"hasil": hasil})