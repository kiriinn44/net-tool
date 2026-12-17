"""Security header untuk semua respons NET-TOOL.

Middleware ASGI murni (bukan BaseHTTPMiddleware) agar tidak mengubah
perilaku streaming/background task. Header hanya ditambahkan bila belum
ada, jadi route yang sengaja menyetel header sendiri tetap menang.

CSP disesuaikan dengan isi situs yang sebenarnya:
- Script dan style inline dipakai di base.html dan halaman tool, jadi
  'unsafe-inline' masih diperlukan. Menghapusnya butuh refactor semua
  template ke file JS/CSS terpisah atau nonce per request.
- DNS Leak Test mem-fetch https://bash.ws dan probe
  https://<label>.<run-id>.bash.ws dari browser, jadi connect-src
  membuka dua host itu saja, bukan semua origin.
- Tidak ada resource eksternal lain (font/gambar/script CDN), jadi
  sisanya dikunci ke 'self' dan object-src dimatikan.

COEP sengaja TIDAK dipasang: mode require-corp akan memblokir probe
no-cors DNS Leak ke bash.ws. COOP/CORP same-origin aman untuk situs
ini karena tidak ada embedding lintas origin yang sah.

HSTS hanya dikirim bila request benar-benar HTTPS: skema langsung
https, atau X-Forwarded-Proto: https dari proxy yang dipercaya
(NET_TOOL_TRUST_PROXY_HEADERS=1 / Render). Tanpa includeSubDomains dan
tanpa preload agar tidak mengunci subdomain lain di domain yang sama.
"""

from client_ip import trust_proxy_headers

CONTENT_SECURITY_POLICY = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self' https://bash.ws https://*.bash.ws",
        "form-action 'self'",
        "base-uri 'self'",
        "frame-ancestors 'none'",
        "object-src 'none'",
    ]
)

SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": (
        "camera=(), microphone=(), geolocation=(), payment=(), "
        "usb=(), browsing-topics=()"
    ),
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

HSTS_VALUE = "max-age=31536000"


def _is_https(scope) -> bool:
    if scope.get("scheme") == "https":
        return True
    if not trust_proxy_headers():
        return False
    for name, value in scope.get("headers", []):
        if name.lower() == b"x-forwarded-proto":
            # Ambil hop pertama: skema yang dilihat proxy terluar.
            proto = value.decode("latin-1").split(",")[0].strip().lower()
            return proto == "https"
    return False


def security_headers_for(scope) -> dict:
    """Header keamanan untuk satu request ASGI (dict nama -> nilai)."""
    headers = dict(SECURITY_HEADERS)
    if _is_https(scope):
        headers["Strict-Transport-Security"] = HSTS_VALUE
    return headers


class SecurityHeadersMiddleware:
    """Tambahkan security header ke setiap respons HTTP."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        extra = security_headers_for(scope)

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = message.setdefault("headers", [])
                existing = {name.lower() for name, _ in headers}
                for name, value in extra.items():
                    if name.lower().encode("latin-1") not in existing:
                        headers.append(
                            (
                                name.lower().encode("latin-1"),
                                value.encode("latin-1"),
                            )
                        )
            await send(message)

        await self.app(scope, receive, send_with_headers)
