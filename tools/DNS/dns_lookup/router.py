from fastapi import APIRouter, Form, Request

from config import render, tool_templates
from .meta import URL
from .service_dns import RECORD_DESCRIPTIONS, RECORD_TYPES, lookup_dns

router = APIRouter()
templates = tool_templates(__file__)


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
        # lookup_dns memilih resolver utama yang ada recordnya dan
        # sesuai konsensus, bukan sekadar NOERROR pertama.
        hasil = lookup_dns(target, record_type)
        hasil_global = hasil["global"]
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
