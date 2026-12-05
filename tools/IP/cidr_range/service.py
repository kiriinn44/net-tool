# KTP service.py | Rumus CIDR Range | tools/IP/cidr_range/service.py
# File apa: Mengubah rentang IP jadi daftar network yang pas dan supernet terkecil.
# Fungsi: Menghitung CIDR, jumlah IP, dan jumlah host untuk IPv4/IPv6.
# Route: Dipanggil router.py pada POST /ip/cidr-range.
# Konsep: Pakai ipaddress bawaan Python; prefix mengikuti panjang alamat IP.
# Kalau error: ValueError diteruskan ke router.py untuk ditampilkan ke halaman.
# Kapan edit: Ubah rumus CIDR/range di sini, bukan route atau tampilan.
# File berhubungan: router.py, cidr_range.html, meta.py.
import ipaddress

def range_ke_cidr(ip_awal: str, ip_akhir: str):
    ip_awal = ip_awal.strip()
    ip_akhir = ip_akhir.strip()
    start = ipaddress.ip_address(ip_awal)
    end = ipaddress.ip_address(ip_akhir)
    if int(end) < int(start):
        raise ValueError("IP Akhir harus lebih besar atau sama dengan IP Awal.")

    # Cari network-network yang menutupi range ini persis (summarize)
    networks = list(ipaddress.summarize_address_range(start, end))

    # Kalau cuma 1 network, itu jawaban paling bersih
    if len(networks) == 1:
        net = networks[0]
        jumlah_host = net.num_addresses if net.version == 6 else max(net.num_addresses - 2, 0)
        return {
            "ip_awal": str(start),
            "ip_akhir": str(end),
            "jumlah_network": 1,
            "networks": [str(net)],
            "cidr_utama": str(net),
            "prefix_utama": net.prefixlen,
            "netmask_utama": str(net.netmask),
            "jumlah_ip": net.num_addresses,
            "jumlah_host": jumlah_host,
            "penjelasan": f"Range ini pas 1 network: {net} (/{net.prefixlen}). Ini yang dipakai di firewall / allowlist."
        }
    else:
        # Kalau tidak pas 1 network, kasih daftarnya + network terkecil yang menutupi semua
        supernet = ipaddress.ip_network(f"{start}/0", strict=False)
        for prefix in range(start.max_prefixlen, -1, -1):
            cand = ipaddress.ip_network(f"{start}/{prefix}", strict=False)
            if end in cand:
                supernet = cand
                break
        total_ip = int(end) - int(start) + 1
        return {
            "ip_awal": str(start),
            "ip_akhir": str(end),
            "jumlah_network": len(networks),
            "networks": [str(n) for n in networks],
            "cidr_utama": str(supernet) if supernet else "-",
            "prefix_utama": supernet.prefixlen if supernet else "-",
            "netmask_utama": str(supernet.netmask) if supernet else "-",
            "jumlah_ip": total_ip,
            "jumlah_host": total_ip,
            "penjelasan": f"Range ini TIDAK pas 1 network. Butuh {len(networks)} network untuk menutupinya persis. Kalau mau 1 baris di firewall, pakai supernet {supernet} (tapi itu lebih lebar dari range yang diminta)."
        }
