# OpenClash: DoH bypass fake-IP

NET-TOOL menghubungi endpoint DNS-over-HTTPS (DoH) langsung ke IP
bootstrap resolver dengan TLS SNI hostname asli dan `trust_env=False`.
Dengan begitu hostname DoH tidak di-resolve oleh DNS sistem dan request
tidak mengikuti proxy environment.

Sebagai lapisan tambahan di jaringan OpenClash fake-IP, domain DoH juga
dikecualikan dari fake-IP agar aplikasi lain yang me-resolve hostname
itu mendapat IP asli. Dua hal yang berbeda, jangan dicampur:

1. **Fake-IP filter** menentukan jawaban DNS: domain di daftar ini
   mendapat IP asli, bukan fake-IP `198.18.x.x`.
2. **Rule proxy group** menentukan jalur koneksi sesudahnya. Arahkan ke
   grup yang sudah ada dan meneruskan ke koneksi yang memang dipakai
   (contoh di bawah: grup `Bypass`). Jangan mengandalkan `DIRECT` bila
   jaringanmu tidak memakainya.

## Daftar fake-IP filter

Tulis polos, satu domain per baris, di file custom yang dibaca
OpenClash (`custom/openclash_custom_fake_filter.list`) atau kotak
Fake-IP-Filter di LuCI. Bentuk `- "+.domain"` hanya untuk YAML Mihomo
langsung, bukan untuk file `.list`.

```text
#DoH NET-TOOL
+.cloudflare-dns.com
dns.google
+.dns.quad9.net
+.dns.opendns.com
+.dns.adguard-dns.com
```

## Rule pengunci jalur

Di custom rules OpenClash, arahkan domain yang sama ke grup pilihanmu:

```yaml
- DOMAIN-SUFFIX,cloudflare-dns.com,Bypass
- DOMAIN,dns.google,Bypass
- DOMAIN-SUFFIX,dns.quad9.net,Bypass
- DOMAIN-SUFFIX,dns.opendns.com,Bypass
- DOMAIN-SUFFIX,dns.adguard-dns.com,Bypass
```

Ganti `Bypass` dengan nama grup di setup-mu bila berbeda. Letakkan rule
ini di atas rule `MATCH` yang lebih umum, karena rule dibaca dari atas
ke bawah.

## Menerapkan

Mengedit file saja belum cukup:

1. Di LuCI OpenClash, buka Overwrite Settings → DNS Settings, centang
   **Fake-IP-Filter**, pilih **Blacklist Mode**.
2. Pastikan custom rules aktif di Rules Setting.
3. **Save & Apply**, restart OpenClash, lalu Flush DNS.
4. Di komputer, bersihkan cache DNS (`ipconfig /flushdns` di Windows)
   bila hostname tadi sudah terlanjur mendapat fake-IP.
5. Verifikasi dengan `nslookup`: hasilnya IP asli resolver, bukan
   `198.18.x.x`.

File config hasil generate OpenClash jangan diedit manual; perubahan
di sana akan ditimpa saat restart. Edit file custom dan setting
overwrite-nya.

Arsip/config OpenClash berisi secret dan kredensial proxy: jangan
dibagikan ke publik atau diupload ke GitHub.
