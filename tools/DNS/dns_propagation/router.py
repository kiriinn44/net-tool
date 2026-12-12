from fastapi import APIRouter, Form, Request
from fastapi.templating import Jinja2Templates

from config import render
from .meta import URL
from .service_dns_propagation import cek_propagasi_dns

router = APIRouter()
templates = Jinja2Templates(directory=["tools/DNS/dns_propagation", "templates"])
RECORD_TYPE_OPTIONS = ("A", "AAAA", "MX", "TXT", "NS")


@router.get(URL)
def halaman(request: Request):
    return render(
        request,
        templates,
        "dns_propagation.html",
        {
            "target": "",
            "record_type": "A",
            "record_types": RECORD_TYPE_OPTIONS,
            "hasil": None,
            "error": None,
        },
    )


@router.post(URL)
def cek(
    request: Request,
    target: str = Form(..., max_length=253),
    record_type: str = Form("A", max_length=16),
):
    try:
        hasil = cek_propagasi_dns(target, record_type)
        error = None
    except ValueError as e:
        hasil = None
        error = str(e)

    return render(
        request,
        templates,
        "dns_propagation.html",
        {
            "target": target,
            "record_type": record_type,
            "record_types": RECORD_TYPE_OPTIONS,
            "hasil": hasil,
            "error": error,
        },
    )
