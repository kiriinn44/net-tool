from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from config import render, tool_templates
from .meta import URL
from .service_dns_leak import ambil_run_id

router = APIRouter()
templates = tool_templates(__file__)


@router.get(URL)
def halaman(request: Request):
    return render(request, templates, "dns_leak.html", {})


@router.post(URL + "/id")
def buat_sesi_tes():
    try:
        return {"run_id": ambil_run_id()}
    except ValueError as error:
        return JSONResponse({"detail": str(error)}, status_code=502)
