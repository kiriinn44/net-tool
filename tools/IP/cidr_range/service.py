# KTP service.py | Rumus CIDR Range | tools/IP/cidr_range/service.py
# File apa: Mengubah rentang IP jadi daftar network yang pas dan supernet terkecil.
# Fungsi: Menghitung CIDR, jumlah IP, dan jumlah host untuk IPv4/IPv6.
# Route: Dipanggil router.py pada POST /ip/cidr-range.
# Konsep: Pakai ipaddress bawaan Python; prefix mengikuti panjang alamat IP.
# Kalau error: ValueError diteruskan ke router.py untuk ditampilkan ke halaman.
# Kapan edit: Ubah rumus CIDR/range di sini, bukan route atau tampilan.
# File berhubungan: router.py, cidr_range.html, meta.py.
import ipaddress

from tools.IP.classification import klasifikasi_ip


def _host_usable(net):
    """Host usable satu network, aturan sama dengan Subnet Calculator."""
    if net.version == 6:
        return net.num_addresses
    if net.prefixlen >= 31:  # /31 point-to-point dan /32 host route
        return net.num_addresses
    return net.num_addresses - 2


def range_ke_cidr(ip_awal: str, ip_akhir: str):
    start = ipaddress.ip_address(ip_awal.strip())
    end = ipaddress.ip_address(ip_akhir.strip())
    if start.version != end.version:
        raise ValueError("IP Awal dan IP Akhir harus sama-sama IPv4 atau IPv6.")
    if int(end) < int(start):
        raise ValueError("IP Akhir harus lebih besar atau sama dengan IP Awal.")

    # Daftar network yang menutupi range ini PERSIS (summarize).
    networks = list(ipaddress.summarize_address_range(start, end))
    cidr_persis = [str(net) for net in networks]
    jenis_awal = klasifikasi_ip(start)
    jenis = jenis_awal if jenis_awal == klasifikasi_ip(end) else "Campuran"

    if len(networks) == 1:
        net = networks[0]
        return {
            "ip_awal": str(start),
            "ip_akhir": str(end),
            "jumlah_network": 1,
            "networks": cidr_persis,
            "cidr_persis": cidr_persis,
            "persis_satu_network": True,
            "cidr_utama": str(net),
            "supernet": str(net),
            "prefix_utama": net.prefixlen,
            "netmask_utama": str(net.netmask),
            "jumlah_ip": net.num_addresses,
            "jumlah_host": _host_usable(net),
            "jenis": jenis,
            "penjelasan": f"Range ini pas 1 network: {net} (/{net.prefixlen}). Ini yang dipakai di firewall / allowlist.",
        }

    # Tidak pas 1 network: daftar persisnya adalah jawaban utama; supernet
    # terkecil hanya alternatif 1 baris yang LEBIH LEBAR dari range.
    supernet = None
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
        "networks": cidr_persis,
        "cidr_persis": cidr_persis,
        "persis_satu_network": False,
        "cidr_utama": str(supernet),
        "supernet": str(supernet),
        "prefix_utama": supernet.prefixlen,
        "netmask_utama": str(supernet.netmask),
        "jumlah_ip": total_ip,
        "jumlah_host": total_ip,
        "jenis": jenis,
        "penjelasan": (
            f"Range ini TIDAK pas 1 network. Butuh {len(networks)} network "
            "untuk menutupinya persis (daftar CIDR persis di atas). Kalau "
            f"mau 1 baris di firewall, pakai supernet {supernet}, tapi itu "
            "lebih lebar dari range yang diminta."
        ),
    }
