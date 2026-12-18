"""Halaman/respons error yang rapi dan tidak membocorkan detail internal.

Aturan format:
- Endpoint JSON (/health, POST /dns/dns-leak/id) selalu JSON.
- Klien yang meminta application/json (tanpa text/html) menerima JSON.
- Browser menerima halaman HTML dengan kerangka/sidebar yang sama
  seperti halaman tool lain.
- Pesan yang ditampilkan generik per status. Detail exception, path
  file, dan isi input pengguna tidak pernah ikut terkirim; untuk 422
  JSON hanya lokasi field + pesan validasi yang disertakan.
"""

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from config import TEMPLATES_DIR, get_sidebar, style_css_version
from security_headers import security_headers_for

logger = logging.getLogger(__name__)

templates = Jinja2Templates(directory=TEMPLATES_DIR)

# Endpoint yang kontraknya JSON, apa pun Accept header-nya.
JSON_PATHS = {"/health", "/dns/dns-leak/id"}

ERROR_TEXT = {
    400: ("Permintaan tidak valid", "Permintaan tidak bisa diproses. Periksa lagi isianmu."),
    403: ("Akses ditolak", "Kamu tidak punya akses ke halaman ini."),
    404: ("Halaman tidak ditemukan", "Alamat yang kamu buka tidak ada di NET-TOOL. Periksa lagi URL-nya."),
    405: ("Metode tidak diizinkan", "Halaman ini tidak menerima cara akses tersebut."),
    422: ("Isian tidak valid", "Ada isian yang formatnya tidak sesuai. Periksa lagi lalu coba kirim ulang."),
    429: ("Terlalu banyak request", "Terlalu banyak request. Tunggu sebentar lalu coba lagi."),
    500: ("Terjadi kesalahan di server", "Server mengalami kesalahan. Coba lagi sebentar lagi."),
    502: ("Layanan luar bermasalah", "Layanan luar yang dibutuhkan sedang bermasalah. Coba lagi sebentar lagi."),
    503: ("Server sedang sibuk", "Server sedang menangani terlalu banyak request eksternal. Tunggu sebentar lalu coba lagi."),
}

DEFAULT_TEXT = ("Terjadi kesalahan", "Permintaan tidak bisa diproses. Coba lagi sebentar lagi.")


def _path(request) -> str:
    url = getattr(request, "url", None)
    return getattr(url, "path", "") or ""


def wants_json(request) -> bool:
    if _path(request) in JSON_PATHS:
        return True
    headers = getattr(request, "headers", None) or {}
    accept = ""
    getter = getattr(headers, "get", None)
    if getter is not None:
        accept = getter("accept") or getter("Accept") or ""
    accept = str(accept).lower()
    return "application/json" in accept and "text/html" not in accept


def _apply_security_headers(request, response):
    """Respons error 500 lahir di luar middleware, jadi pasang sendiri."""
    scope = getattr(request, "scope", None)
    if isinstance(scope, dict):
        for name, value in security_headers_for(scope).items():
            response.headers.setdefault(name, value)
    return response


def error_response(request, status_code, headers=None, json_detail=None):
    """Bangun respons error HTML/JSON sesuai klien, header asli dipertahankan."""
    title, message = ERROR_TEXT.get(status_code, DEFAULT_TEXT)
    extra_headers = dict(headers or {})

    if wants_json(request):
        body = {"detail": message, "status": status_code}
        if json_detail is not None:
            body["errors"] = json_detail
        response = JSONResponse(body, status_code=status_code, headers=extra_headers)
        return _apply_security_headers(request, response)

    # Halaman HTML butuh Request ASGI asli untuk render base.html.
    # Pemanggil unit-test dengan request pura-pura jatuh ke teks biasa
    # dengan pesan yang sama, bukan error baru.
    if isinstance(getattr(request, "scope", None), dict):
        try:
            response = templates.TemplateResponse(
                request,
                "error.html",
                {
                    "request": request,
                    "sidebar": get_sidebar(),
                    "style_css_version": style_css_version(),
                    "breadcrumb": "Tool > Error",
                    "status_code": status_code,
                    "title": title,
                    "message": message,
                },
                status_code=status_code,
                headers=extra_headers,
            )
            return _apply_security_headers(request, response)
        except Exception:
            logger.exception("Gagal merender halaman error %s", status_code)

    response = PlainTextResponse(
        f"{status_code} {title}. {message}",
        status_code=status_code,
        headers=extra_headers,
    )
    return _apply_security_headers(request, response)


def _sanitized_validation_errors(exc: RequestValidationError):
    """Lokasi field + pesan saja; nilai input tidak ikut terkirim."""
    cleaned = []
    for error in exc.errors():
        cleaned.append(
            {
                "loc": [str(part) for part in error.get("loc", ())],
                "msg": str(error.get("msg", "tidak valid")),
                "type": str(error.get("type", "value_error")),
            }
        )
    return cleaned


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        # Header bawaan exception (mis. Allow pada 405) diteruskan utuh.
        return error_response(request, exc.status_code, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ):
        return error_response(
            request,
            422,
            json_detail=_sanitized_validation_errors(exc),
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        # Detail hanya ke log server, tidak ke pengunjung.
        logger.exception("Kesalahan tak tertangani pada %s", _path(request))
        return error_response(request, 500)
