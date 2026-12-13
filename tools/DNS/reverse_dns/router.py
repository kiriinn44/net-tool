from fastapi import APIRouter, Form, Request

from config import render, tool_templates
from .meta import URL
from .service_reverse_dns import reverse_lookup

router = APIRouter()
templates = tool_templates(__file__)


def _context(target="", hasil=None, error=None):
    return {"target": target, "hasil": hasil, "error": error}


@router.get(URL)
def halaman(request: Request):
    return render(request, templates, "reverse_dns.html", _context())


@router.post(URL)
def lookup(request: Request, target: str = Form(..., max_length=253)):
    try:
        hasil = reverse_lookup(target)
        error = None
    except ValueError as exc:
        hasil = None
        error = str(exc)

    return render(
        request,
        templates,
        "reverse_dns.html",
        _context(target, hasil, error),
    )
