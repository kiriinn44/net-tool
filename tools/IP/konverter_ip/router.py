from fastapi import APIRouter, Request, Form
from fastapi.templating import Jinja2Templates
from .service import konversi
from config import render

router = APIRouter()
templates = Jinja2Templates(directory=["tools/IP/konverter_ip", "templates"])

@router.get("/konverter-ip")
def halaman(request: Request):
    return render(request, templates, "konverter_ip.html", {"hasil": None})

@router.post("/konverter-ip")
def hitung(request: Request, ip: str = Form(...)):
    try:
        hasil = konversi(ip)
    except Exception as e:
        hasil = {"error": str(e)}
    return render(request, templates, "konverter_ip.html", {"hasil": hasil})