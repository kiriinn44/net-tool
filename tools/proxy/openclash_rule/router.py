from fastapi import APIRouter, Form, Request

from config import render, tool_templates
from .meta import URL
from .service import MODE_DOMAIN, buat_rule_openclash

router = APIRouter()
templates = tool_templates(__file__)


def _render(request: Request, daftar: str, grup: str, mode_domain: str, hasil, error):
    return render(
        request,
        templates,
        "openclash_rule.html",
        {
            "daftar": daftar,
            "grup": grup,
            "mode_domain": mode_domain,
            "modes": MODE_DOMAIN,
            "hasil": hasil,
            "error": error,
        },
    )


@router.get(URL)
def halaman(request: Request):
    return _render(request, "", "Bypass", "DOMAIN-SUFFIX", None, None)


@router.post(URL)
def buat(
    request: Request,
    daftar: str = Form(..., max_length=4096),
    grup: str = Form("Bypass", max_length=64),
    mode_domain: str = Form("DOMAIN-SUFFIX", max_length=16),
):
    try:
        hasil = buat_rule_openclash(daftar, grup=grup, mode_domain=mode_domain)
        error = None
    except ValueError as exc:
        hasil = None
        error = str(exc)
    return _render(request, daftar, grup, mode_domain, hasil, error)
