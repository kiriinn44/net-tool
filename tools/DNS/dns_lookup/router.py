from fastapi import APIRouter, Form, Request
from fastapi.templating import Jinja2Templates

from config import render
from .meta import URL
from .service_dns import RECORD_DESCRIPTIONS, RECORD_TYPES, lookup_dns_global

router = APIRouter()
templates = Jinja2Templates(directory=["tools/DNS/dns_lookup", "templates"])


@router.get(URL)
def halaman(request: Request):
    return render(
        request,
        templates,
        "dns_lookup.html",
        {
            "target": "",
            "record_type": "A",
            "record_types": [name for name in RECORD_TYPES if name != "PTR"],
            "record_descriptions": RECORD_DESCRIPTIONS,
            "hasil": None,
            "global": None,
            "error": None,
        },
    )


@router.post(URL)
def lookup(
    request: Request,
    target: str = Form(..., max_length=253),
    record_type: str = Form("A", max_length=16),
):
    try:
        hasil_global = lookup_dns_global(target, record_type)
        primary_result = next(
            (
                result for result in hasil_global["results"]
                if result["success"]
            ),
            hasil_global["results"][0],
        )
        hasil = {
            "target": hasil_global["target"],
            "query_name": hasil_global["query_name"],
            "record_type": hasil_global["record_type"],
            "explanation": hasil_global["explanation"],
            "status": primary_result["status"],
            "records": primary_result["records"],
            "resolver": primary_result["resolver"],
        }
        error = None
    except ValueError as e:
        hasil = None
        hasil_global = None
        error = str(e)

    return render(
        request,
        templates,
        "dns_lookup.html",
        {
            "target": target,
            "record_type": record_type,
            "record_types": [name for name in RECORD_TYPES if name != "PTR"],
            "record_descriptions": RECORD_DESCRIPTIONS,
            "hasil": hasil,
            "global": hasil_global,
            "error": error,
        },
    )
