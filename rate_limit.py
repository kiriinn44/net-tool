"""Rate limit in-memory untuk tool yang memicu request eksternal.

Batas dihitung per alamat IP klien dan per kelompok tool dengan sliding
window 60 detik. Nilai default dapat diubah lewat environment:

- NET_TOOL_RATE_LIMIT_EXTERNAL_PER_MINUTE (default 30)
- NET_TOOL_RATE_LIMIT_HEAVY_PER_MINUTE (default 10)

Isi 0 untuk menonaktifkan kelompok tersebut, misalnya saat pengembangan
lokal. Header X-Forwarded-For hanya dipercaya bila
NET_TOOL_TRUST_PROXY_HEADERS=1 atau aplikasi berjalan di Render
(RENDER=true), karena di belakang reverse proxy alamat koneksi langsung
adalah alamat proxy, bukan pengunjung.
"""

import ipaddress
import math
import os
import threading
import time
from collections import deque

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import PlainTextResponse


WINDOW_SECONDS = 60

# Tool eksternal biasa: beberapa request DoH/RDAP/DNS per submit.
EXTERNAL_PATHS = {
    "/dns/dns-lookup",
    "/dns/dns-propagation",
    "/dns/reverse-dns",
    "/dns/dns-leak/id",
    "/ip/whois",
}

# Tool berat: membuka koneksi lewat proxy pilihan user atau memeriksa
# banyak subdomain sekaligus.
HEAVY_PATHS = {
    "/proxy/proxy-checker",
    "/dns/subdomain-finder",
}


def _env_limit(name, default):
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(value, 0)


class ExternalToolRateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        self.limits = {
            "external": _env_limit(
                "NET_TOOL_RATE_LIMIT_EXTERNAL_PER_MINUTE", 30
            ),
            "heavy": _env_limit("NET_TOOL_RATE_LIMIT_HEAVY_PER_MINUTE", 10),
        }
        self._requests = {}
        self._lock = threading.Lock()
        self.trust_proxy_headers = (
            os.getenv("NET_TOOL_TRUST_PROXY_HEADERS", "").strip().lower()
            in {"1", "true", "yes"}
            or os.getenv("RENDER", "").strip().lower() == "true"
        )

    def _group_for_path(self, path):
        if path in HEAVY_PATHS:
            return "heavy"
        if path in EXTERNAL_PATHS:
            return "external"
        return None

    def _check(self, group, client_ip, now):
        limit = self.limits[group]
        if limit == 0:
            return True, 0, None

        key = (group, client_ip)
        cutoff = now - WINDOW_SECONDS
        with self._lock:
            timestamps = self._requests.setdefault(key, deque())
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) >= limit:
                retry_after = max(
                    1, math.ceil(timestamps[0] + WINDOW_SECONDS - now)
                )
                return False, 0, retry_after

            timestamps.append(now)
            remaining = limit - len(timestamps)

            # Bersihkan kunci kosong sesekali agar memori tidak tumbuh
            # tanpa batas pada server yang berjalan lama.
            if len(self._requests) > 10000:
                empty_keys = [
                    item_key
                    for item_key, item_timestamps in self._requests.items()
                    if not item_timestamps
                    or item_timestamps[-1] <= cutoff
                ]
                for item_key in empty_keys:
                    del self._requests[item_key]

            return True, remaining, None

    def _client_ip(self, request):
        if self.trust_proxy_headers:
            forwarded_for = request.headers.get("x-forwarded-for", "")
            for candidate in forwarded_for.split(","):
                candidate = candidate.strip()
                try:
                    return str(ipaddress.ip_address(candidate))
                except ValueError:
                    continue
        return request.client.host if request.client else "unknown"

    async def dispatch(self, request, call_next):
        if request.method != "POST":
            return await call_next(request)

        group = self._group_for_path(request.url.path)
        if group is None:
            return await call_next(request)

        client_ip = self._client_ip(request)
        allowed, remaining, retry_after = self._check(
            group, client_ip, time.monotonic()
        )
        limit = self.limits[group]

        if not allowed:
            return PlainTextResponse(
                "Terlalu banyak request. Tunggu sebentar lalu coba lagi.",
                status_code=429,
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(limit),
                    "X-RateLimit-Remaining": "0",
                },
            )

        response = await call_next(request)
        if limit:
            response.headers["X-RateLimit-Limit"] = str(limit)
            response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response
