from fastapi import APIRouter, Form, Request

from config import render, tool_templates
from .meta import URL
from .service import (
    COMMON_PORTS,
    DEFAULT_PRESET_PORTS,
    PortCheckerError,
    check_ports,
)

router = APIRouter()
templates = tool_templates(__file__)


def _render(request, target, preset_ports, manual_ports, hasil, error):
    return render(
        request,
        templates,
        "port_checker.html",
        {
            "target": target,
            "common_ports": COMMON_PORTS,
            "selected_ports": set(preset_ports),
            "manual_ports": manual_ports,
            "hasil": hasil,
            "error": error,
        },
    )


@router.get(URL)
def halaman(request: Request):
    return _render(request, "", DEFAULT_PRESET_PORTS, "", None, None)


@router.post(URL)
def periksa(
    request: Request,
    target: str = Form(..., max_length=2048),
    preset_ports: list[int] = Form(default=[]),
    manual_ports: str = Form(default="", max_length=256),
):
    try:
        hasil = check_ports(target, preset_ports, manual_ports)
        error = None
    except PortCheckerError as exc:
        hasil = None
        error = str(exc)
    return _render(request, target, preset_ports, manual_ports, hasil, error)
