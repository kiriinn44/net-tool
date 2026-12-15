# KTP service.py | Rumus VLSM Planner | tools/IP/vlsm_planner/service.py
# File apa: Mengalokasikan subnet IPv4 berdasarkan host dan IPv6 berdasarkan prefix.
# Fungsi: Mengurutkan blok terbesar-dulu dan menghitung detail tiap subnet.
# Route: Dipanggil router.py pada POST /ip/vlsm-planner.
# Konsep: IPv4 mengalokasikan kebutuhan host; IPv6 mengalokasikan prefix CIDR.
# Kalau error: ValueError menjelaskan CIDR, daftar kebutuhan, atau kapasitas yang salah.
# Kapan edit: Ubah parsing kebutuhan atau algoritma alokasi VLSM di sini.
# File berhubungan: router.py, vlsm_planner.html, meta.py.
import ipaddress

from tools.IP.classification import klasifikasi_network


def _baca_kebutuhan(teks):
    kebutuhan = []
    for nomor_baris, baris in enumerate(teks.splitlines(), start=1):
        if not baris.strip():
            continue
        if "," not in baris:
            raise ValueError(
                f"Baris {nomor_baris} harus memakai format Nama, jumlah host."
            )

        nama, jumlah_teks = baris.rsplit(",", 1)
        nama = nama.strip()
        try:
            jumlah_host = int(jumlah_teks.strip())
        except ValueError as e:
            raise ValueError(
                f"Jumlah host pada baris {nomor_baris} harus berupa angka bulat."
            ) from e

        if not nama:
            raise ValueError(f"Nama subnet pada baris {nomor_baris} tidak boleh kosong.")
        if jumlah_host < 1:
            raise ValueError(f"Jumlah host pada baris {nomor_baris} harus lebih dari 0.")
        kebutuhan.append({"nama": nama, "host": jumlah_host})

    if not kebutuhan:
        raise ValueError("Masukkan minimal satu kebutuhan subnet.")
    return kebutuhan


def _baca_prefix_ipv6(teks):
    kebutuhan = []
    for nomor_baris, baris in enumerate(teks.splitlines(), start=1):
        if not baris.strip():
            continue
        if "," not in baris:
            raise ValueError(
                f"Baris {nomor_baris} harus memakai format Nama, prefix (contoh: LAN, /64)."
            )

        nama, prefix_teks = baris.rsplit(",", 1)
        nama = nama.strip()
        prefix_teks = prefix_teks.strip()
        if prefix_teks.startswith("/"):
            prefix_teks = prefix_teks[1:]
        try:
            prefix = int(prefix_teks)
        except ValueError as e:
            raise ValueError(
                f"Prefix pada baris {nomor_baris} harus berupa angka 0 sampai 128, "
                "contoh /64."
            ) from e

        if not nama:
            raise ValueError(f"Nama subnet pada baris {nomor_baris} tidak boleh kosong.")
        if not 0 <= prefix <= 128:
            raise ValueError(f"Prefix pada baris {nomor_baris} harus antara /0 dan /128.")
        kebutuhan.append({"nama": nama, "prefix": prefix})

    if not kebutuhan:
        raise ValueError("Masukkan minimal satu kebutuhan subnet.")
    return kebutuhan


def _ukuran_blok(jumlah_host):
    alamat_dibutuhkan = max(jumlah_host + 2, 4)
    if alamat_dibutuhkan > 2**32:
        raise ValueError(f"Kebutuhan {jumlah_host} host melebihi kapasitas IPv4.")

    bit_host = (alamat_dibutuhkan - 1).bit_length()
    prefix = 32 - bit_host
    jumlah_alamat = 1 << bit_host
    return prefix, jumlah_alamat


def _rencanakan_ipv6(network_dasar, daftar_kebutuhan):
    kebutuhan = _baca_prefix_ipv6(daftar_kebutuhan)
    for item in kebutuhan:
        if item["prefix"] < network_dasar.prefixlen:
            raise ValueError(
                f"Prefix /{item['prefix']} untuk {item['nama']} lebih luas daripada "
                f"network dasar {network_dasar}."
            )

    kebutuhan.sort(key=lambda item: item["prefix"])
    total_alamat = sum(1 << (128 - item["prefix"]) for item in kebutuhan)
    if total_alamat > network_dasar.num_addresses:
        raise ValueError(
            f"Kebutuhan subnet memerlukan {total_alamat:,} alamat, sedangkan "
            f"{network_dasar} hanya memiliki {network_dasar.num_addresses:,} alamat."
        )

    alokasi = []
    alamat_berikutnya = int(network_dasar.network_address)
    alamat_terakhir = int(network_dasar[-1])
    for item in kebutuhan:
        prefix = item["prefix"]
        jumlah_alamat = 1 << (128 - prefix)
        alamat_awal = (
            (alamat_berikutnya + jumlah_alamat - 1) // jumlah_alamat
        ) * jumlah_alamat
        alamat_akhir = alamat_awal + jumlah_alamat - 1
        if alamat_akhir > alamat_terakhir:
            raise ValueError(
                f"Kebutuhan subnet tidak muat di dalam network {network_dasar}."
            )

        subnet = ipaddress.ip_network(
            (ipaddress.IPv6Address(alamat_awal), prefix),
            strict=True,
        )
        alokasi.append({
            "nama": item["nama"],
            "prefix": prefix,
            "network": str(subnet.network_address),
            "range_alamat": f"{subnet.network_address} - {subnet[-1]}",
            "jumlah_alamat": f"{subnet.num_addresses:,}".replace(",", "."),
        })
        alamat_berikutnya = alamat_akhir + 1

    sisa_networks = []
    if alamat_berikutnya <= alamat_terakhir:
        sisa_networks = [
            str(network)
            for network in ipaddress.summarize_address_range(
                ipaddress.IPv6Address(alamat_berikutnya),
                ipaddress.IPv6Address(alamat_terakhir),
            )
        ]

    return {
        "versi": 6,
        "network_dasar": str(network_dasar),
        "jenis_network_dasar": klasifikasi_network(network_dasar),
        "jumlah_subnet": len(alokasi),
        "total_alamat_dialokasikan": f"{total_alamat:,}".replace(",", "."),
        "alokasi": alokasi,
        "sisa_networks": sisa_networks,
    }


def rencanakan_vlsm(network_cidr, daftar_kebutuhan):
    try:
        network_dasar = ipaddress.ip_network(network_cidr.strip(), strict=False)
    except ValueError as e:
        raise ValueError(f"Network dasar CIDR tidak valid: {e}") from e
    if network_dasar.version == 6:
        return _rencanakan_ipv6(network_dasar, daftar_kebutuhan)

    kebutuhan = _baca_kebutuhan(daftar_kebutuhan)
    kebutuhan.sort(key=lambda item: item["host"], reverse=True)

    ukuran = [
        (item, *_ukuran_blok(item["host"]))
        for item in kebutuhan
    ]
    total_alamat = sum(jumlah_alamat for _, _, jumlah_alamat in ukuran)
    if total_alamat > network_dasar.num_addresses:
        raise ValueError(
            f"Kebutuhan subnet memerlukan {total_alamat} alamat termasuk network "
            f"dan broadcast, sedangkan {network_dasar} hanya memiliki "
            f"{network_dasar.num_addresses} alamat."
        )

    alokasi = []
    alamat_berikutnya = int(network_dasar.network_address)
    alamat_terakhir = int(network_dasar.broadcast_address)
    for item, prefix, jumlah_alamat in ukuran:
        alamat_awal = (
            (alamat_berikutnya + jumlah_alamat - 1) // jumlah_alamat
        ) * jumlah_alamat
        alamat_akhir = alamat_awal + jumlah_alamat - 1
        if alamat_akhir > alamat_terakhir:
            raise ValueError(
                f"Kebutuhan subnet tidak muat di dalam network {network_dasar}."
            )

        subnet = ipaddress.ip_network(
            f"{ipaddress.IPv4Address(alamat_awal)}/{prefix}",
            strict=True,
        )
        alokasi.append({
            "nama": item["nama"],
            "kebutuhan_host": item["host"],
            "network": str(subnet.network_address),
            "broadcast": str(subnet.broadcast_address),
            "range_host": f"{subnet.network_address + 1} - {subnet.broadcast_address - 1}",
            "subnet_mask": str(subnet.netmask),
            "jumlah_host_usable": subnet.num_addresses - 2,
            "utilisasi_host_persen": round(
                item["host"] / (subnet.num_addresses - 2) * 100, 2
            ),
            "prefix": subnet.prefixlen,
        })
        alamat_berikutnya = alamat_akhir + 1

    # Sisa ruang + utilisasi, sama seperti yang sudah ditampilkan IPv6.
    sisa_networks = []
    sisa_alamat = 0
    if alamat_berikutnya <= alamat_terakhir:
        sisa_alamat = alamat_terakhir - alamat_berikutnya + 1
        sisa_networks = [
            str(network)
            for network in ipaddress.summarize_address_range(
                ipaddress.IPv4Address(alamat_berikutnya),
                ipaddress.IPv4Address(alamat_terakhir),
            )
        ]
    total_dasar = network_dasar.num_addresses
    utilisasi = round(total_alamat / total_dasar * 100, 2) if total_dasar else 0
    return {
        "versi": 4,
        "network_dasar": str(network_dasar),
        "jenis_network_dasar": klasifikasi_network(network_dasar),
        "total_kebutuhan_host": sum(item["host"] for item in kebutuhan),
        "total_alamat_dasar": total_dasar,
        "total_alamat_dialokasikan": total_alamat,
        "sisa_alamat": sisa_alamat,
        "sisa_networks": sisa_networks,
        "utilisasi_persen": utilisasi,
        "alokasi": alokasi,
    }
