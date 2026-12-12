from dns.exception import DNSException
from fastapi import APIRouter, Form, Request
from fastapi.templating import Jinja2Templates

from config import render
from .meta import URL
from .service_reverse_dns import reverse_lookup

router = APIRouter()
templates = Jinja2Templates(directory=["tools/DNS/reverse_dns", "templates"])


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
    except DNSException as exc:
        hasil = None
        error = f"Resolver DNS tidak dapat menyelesaikan pencarian PTR: {exc}"

    return render(
        request,
        templates,
        "reverse_dns.html",
        _context(target, hasil, error),
    )
