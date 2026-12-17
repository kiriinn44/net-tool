# Deployment Render

NET-TOOL dapat dijalankan di Render dengan start command dari `Procfile`:

```text
uvicorn main:app --host 0.0.0.0 --port $PORT
```

Catatan keamanan dan konfigurasi:

- Jangan aktifkan `NET_TOOL_ALLOW_PRIVATE_PROXY` di Render. Environment
  variable itu hanya untuk pengujian proxy LAN di komputer lokal; di
  deployment publik proxy private/loopback/link-local harus tetap
  diblokir.
- Rate limit tool eksternal aktif secara default: 30 request/menit/IP
  untuk DNS Lookup, Propagasi DNS, Reverse DNS, dan WHOIS; 10
  request/menit/IP untuk Proxy Checker dan Subdomain Finder.
- Di Render, `X-Forwarded-For` dipercaya untuk identitas rate limit
  karena request masuk lewat reverse proxy Render. Di luar Render,
  header itu hanya dipercaya bila `NET_TOOL_TRUST_PROXY_HEADERS=1`.
- Rate limit masih in-memory per proses. Untuk satu instance Render ini
  cukup; bila nanti memakai beberapa instance/worker, gunakan shared
  store seperti Redis agar batasnya konsisten.
- Query DoH memakai IP bootstrap resolver dengan SNI hostname asli dan
  `trust_env=False`, jadi tidak mengikuti proxy environment.
- Dependensi runtime dipin persis di `requirements.txt`; CI GitHub
  Actions menjalankan suite penuh pada push `main` dan pull request.
- `GET /health` tersedia untuk health check platform/monitoring:
  JSON `{"status": "ok", "tools": <jumlah tool>}`, tanpa request
  eksternal dan tanpa rate limit tool eksternal.
- Semua respons membawa security header (CSP, nosniff, frame deny,
  referrer, permissions, COOP/CORP). HSTS hanya dikirim pada request
  HTTPS, termasuk lewat `X-Forwarded-Proto` dari proxy tepercaya.
- Halaman error 404/405/422/429/5xx tampil rapi untuk browser dan
  tetap JSON untuk klien API; `/docs`, `/redoc`, dan `/openapi.json`
  dimatikan.
