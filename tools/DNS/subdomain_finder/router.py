from dns.exception import DNSException
from fastapi import APIRouter, Form, Request
from fastapi.templating import Jinja2Templates

from config import render
from .meta import URL
from .service_subdomain_finder import find_subdomains

router = APIRouter()
templates = Jinja2Templates(directory=["tools/DNS/subdomain_finder", "templates"])


def _context(target="", hasil=None, error=None):
    return {"target": target, "hasil": hasil, "error": error}


@router.get(URL)
def halaman(request: Request):
    return render(request, templates, "subdomain_finder.html", _context())


@router.post(URL)
def cari(request: Request, target: str = Form(..., max_length=253)):
    try:
        hasil = find_subdomains(target)
        error = None
    except ValueError as exc:
        hasil = None
        error = str(exc)
    except DNSException as exc:
        hasil = None
        error = f"Resolver DNS gagal menyelesaikan pencarian: {exc}"

    return render(
        request,
        templates,
        "subdomain_finder.html",
        _context(target, hasil, error),
    )
