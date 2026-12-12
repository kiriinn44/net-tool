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
