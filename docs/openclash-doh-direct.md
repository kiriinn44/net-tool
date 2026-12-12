# OpenClash: DoH DIRECT dan bypass fake-IP

NET-TOOL menghubungi endpoint DNS-over-HTTPS (DoH) langsung ke IP
bootstrap resolver dengan TLS SNI hostname asli dan `trust_env=False`.
Dengan begitu hostname DoH tidak di-resolve oleh DNS sistem dan request
tidak mengikuti proxy environment.

Sebagai lapisan wajib di jaringan OpenClash fake-IP, domain DoH juga harus
dikecualikan dari fake-IP dan diarahkan `DIRECT`. Tambahkan potongan
berikut ke konfigurasi OpenClash/Mihomo yang dipakai.

```yaml
dns:
  fake-ip-filter:
    - "+.cloudflare-dns.com"
    - "dns.google"
    - "+.dns.quad9.net"
    - "+.dns.opendns.com"
    - "+.dns.adguard-dns.com"

rules:
  - DOMAIN-SUFFIX,cloudflare-dns.com,DIRECT
  - DOMAIN,dns.google,DIRECT
  - DOMAIN-SUFFIX,dns.quad9.net,DIRECT
  - DOMAIN-SUFFIX,dns.opendns.com,DIRECT
  - DOMAIN-SUFFIX,dns.adguard-dns.com,DIRECT
```

Catatan:

- Letakkan rule `DIRECT` di atas rule proxy dan rule `MATCH` yang lebih
  umum, karena rule dibaca dari atas ke bawah.
- Jika konfigurasi sudah mempunyai `dns.fake-ip-filter` atau `rules`,
  gabungkan isinya; jangan membuat key yang sama dua kali.
- Setelah mengubah konfigurasi, restart/reload OpenClash dan bersihkan
  cache DNS di komputer bila hostname DoH sebelumnya sudah terlanjur
  mendapat fake-IP.
