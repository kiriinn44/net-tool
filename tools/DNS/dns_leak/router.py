from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from fastapi.templating import Jinja2Templates

from config import render
from .meta import URL
from .service_dns_leak import ambil_run_id

router = APIRouter()
templates = Jinja2Templates(directory=["tools/DNS/dns_leak", "templates"])


@router.get(URL)
def halaman(request: Request):
    return render(request, templates, "dns_leak.html", {})


@router.post(URL + "/id")
def buat_sesi_tes():
    try:
        return {"run_id": ambil_run_id()}
    except ValueError as error:
        return JSONResponse({"detail": str(error)}, status_code=502)
