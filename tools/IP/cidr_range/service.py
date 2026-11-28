# tools/IP/cidr_range/service.py - Cuma rumus, tidak ada router / HTML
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
        return {
            "ip_awal": str(start),
            "ip_akhir": str(end),
            "jumlah_network": 1,
            "networks": [str(net)],
            "cidr_utama": str(net),
            "prefix_utama": net.prefixlen,
            "netmask_utama": str(net.netmask),
            "jumlah_ip": net.num_addresses,
            "jumlah_host": max(net.num_addresses - 2, 0),
            "penjelasan": f"Range ini pas 1 network: {net} (/{net.prefixlen}). Ini yang dipakai di firewall / allowlist."
        }
    else:
        # Kalau tidak pas 1 network, kasih daftarnya + network terkecil yang menutupi semua
        supernet = networks[0].supernet(new_prefix=0) if False else None
        # Cari supernet terkecil yang menampung start-end
        # Cara gampang: coba dari /32 turun sampai ketemu yang menampung
        for prefix in range(32, -1, -1):
            # Buat network dari IP awal dengan prefix ini
            try:
                cand = ipaddress.ip_network(f"{start}/{prefix}", strict=False)
                if start in cand and end in cand:
                    supernet = cand
                    break
            except:
                continue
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
