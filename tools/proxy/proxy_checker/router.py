from fastapi import APIRouter, Form, Request
from fastapi.templating import Jinja2Templates

from config import render
from .meta import URL
from .service_proxy_checker import cek_proxy

router = APIRouter()
templates = Jinja2Templates(directory=["tools/proxy/proxy_checker", "templates"])
PROTO_OPTIONS = ("http", "https", "socks4", "socks5")

@router.get(URL)
def halaman(request: Request):
    return render(
        request,
        templates,
        "proxy_checker.html",
        {
            "proxy_url": "",
            "proto": "http",
            "username": "",
            "password": "",
            "protos": PROTO_OPTIONS,
            "hasil": None,
            "error": None,
        },
    )

@router.post(URL)
def cek(
    request: Request,
    proxy_url: str = Form(..., max_length=512),
    proto: str = Form("http", max_length=16),
    username: str = Form("", max_length=128),
    password: str = Form("", max_length=256),
):
    try:
        hasil = cek_proxy(proxy_url, proto=proto, username=username, password=password)
        error = None
    except ValueError as e:
        hasil = None
        error = str(e)

    return render(
        request,
        templates,
        "proxy_checker.html",
        {
            "proxy_url": proxy_url,
            "proto": proto,
            "username": username,
            # Jangan kirim password kembali ke HTML response.
            "password": "",
            "protos": PROTO_OPTIONS,
            "hasil": hasil,
            "error": error,
        },
    )

