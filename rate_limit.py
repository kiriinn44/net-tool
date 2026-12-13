"""Rate limit in-memory untuk tool yang memicu request eksternal.

Batas dihitung per alamat IP klien dan per kelompok tool dengan sliding
window 60 detik. Nilai default dapat diubah lewat environment:

- NET_TOOL_RATE_LIMIT_EXTERNAL_PER_MINUTE (default 30)
- NET_TOOL_RATE_LIMIT_HEAVY_PER_MINUTE (default 10)

Isi 0 untuk menonaktifkan kelompok tersebut, misalnya saat pengembangan
lokal. Header proxy hanya dipercaya bila NET_TOOL_TRUST_PROXY_HEADERS=1 atau
aplikasi berjalan di Render (RENDER=true). CF-Connecting-IP diutamakan;
fallback X-Forwarded-For memakai entri terakhir yang ditambahkan proxy
tepercaya, bukan entri pertama yang bisa dipalsukan pengunjung.

Konkurensi request eksternal juga dibatasi agar request lambat tidak
menghabiskan threadpool: NET_TOOL_EXTERNAL_CONCURRENCY (default 8) dan
NET_TOOL_HEAVY_CONCURRENCY (default 4). Isi 0 untuk menonaktifkan batas
konkurensi kelompok tersebut.
"""

import math
import os
import threading
import time
from collections import deque

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import PlainTextResponse

from client_ip import resolve_client_ip, trust_proxy_headers


WINDOW_SECONDS = 60

# Tool eksternal biasa: beberapa request DoH/RDAP/DNS per submit.
EXTERNAL_PATHS = {
    "/dns/dns-lookup",
    "/dns/dns-propagation",
    "/dns/reverse-dns",
    "/dns/dns-leak/id",
    "/ip/cek-ip",
    "/ip/my-ip",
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
        self.trust_proxy_headers = trust_proxy_headers()
        self.concurrency_limits = {
            "external": _env_limit("NET_TOOL_EXTERNAL_CONCURRENCY", 8),
            "heavy": _env_limit("NET_TOOL_HEAVY_CONCURRENCY", 4),
        }
        self._semaphores = {
            group: (
                threading.BoundedSemaphore(limit) if limit else None
            )
            for group, limit in self.concurrency_limits.items()
        }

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
        remote_addr = request.client.host if request.client else None
        ip, _source = resolve_client_ip(
            getattr(request, "headers", {}),
            remote_addr,
            trusted=self.trust_proxy_headers,
        )
        return str(ip) if ip is not None else "unknown"

    async def dispatch(self, request, call_next):
        # My Public IP adalah GET, tetapi lookup ASN-nya memicu request
        # eksternal sehingga tetap masuk kelompok external.
        if request.method != "POST" and not (
            request.method == "GET" and request.url.path == "/ip/my-ip"
        ):
            return await call_next(request)

        group = self._group_for_path(request.url.path)
        if group is None:
            return await call_next(request)

        semaphore = self._semaphores[group]
        acquired = semaphore.acquire(blocking=False) if semaphore else True
        if not acquired:
            return PlainTextResponse(
                "Server sedang menangani terlalu banyak request eksternal. "
                "Tunggu sebentar lalu coba lagi.",
                status_code=503,
                headers={"Retry-After": "1"},
            )

        try:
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
        finally:
            if semaphore:
                semaphore.release()
