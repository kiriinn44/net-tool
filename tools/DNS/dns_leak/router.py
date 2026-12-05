from fastapi import APIRouter, Request
from fastapi.templating import Jinja2Templates

from config import render
from .meta import URL

router = APIRouter()
templates = Jinja2Templates(directory=["tools/DNS/dns_leak", "templates"])


@router.get(URL)
def halaman(request: Request):
    return render(request, templates, "dns_leak.html", {})
