from fastapi import APIRouter, Form, Request

from config import render, tool_templates
from .meta import URL
from .service import check_http_headers

router = APIRouter()
templates = tool_templates(__file__)


def _render(request, target, hasil, error):
    return render(
        request,
        templates,
        "http_header_checker.html",
        {"target": target, "hasil": hasil, "error": error},
    )


@router.get(URL)
def halaman(request: Request):
    return _render(request, "", None, None)


@router.post(URL)
def periksa(request: Request, target: str = Form(..., max_length=2048)):
    try:
        hasil = check_http_headers(target)
        error = None
    except ValueError as exc:
        hasil = None
        error = str(exc)
    return _render(request, target, hasil, error)
