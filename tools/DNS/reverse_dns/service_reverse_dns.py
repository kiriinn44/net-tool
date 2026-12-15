import ipaddress

from tools.DNS.dns_lookup.service_dns import (
    klasifikasi_hasil_resolver,
    lookup_via_direct_doh,
)


def reverse_lookup(target):
    try:
        address = ipaddress.ip_address(target.strip())
    except ValueError as error:
        raise ValueError("Masukkan alamat IPv4 atau IPv6 yang valid.") from error

    if not address.is_global:
        # IP privat/CGNAT/loopback/link-local/dokumentasi tidak punya
        # PTR publik yang bermakna, dan mengirimnya ke resolver publik
        # hanya membocorkan alamat jaringan internal. Jangan query.
        return {
            "ip": str(address),
            "hostname": None,
            "status": "Tidak Dicek (IP Non-Publik)",
            "detail": (
                "Alamat ini bukan IP publik global, jadi tidak dikirim "
                "ke resolver PTR publik. PTR untuk alamat internal hanya "
                "ada di DNS lokal jaringan pemiliknya."
            ),
        }

    result = lookup_via_direct_doh(address.reverse_pointer, "PTR")
    kelas = klasifikasi_hasil_resolver(result)
    if kelas == "gagal":
        # SERVFAIL/REFUSED/timeout/gagal transport: resolver tidak
        # berhasil menjawab, ini BUKAN bukti PTR tidak ada.
        detail = result.get("status", "gagal")
        if detail.startswith("Query gagal: "):
            detail = detail[len("Query gagal: "):]
        raise ValueError(
            "Resolver DNS gagal menyelesaikan pencarian PTR "
            f"({detail}). Hasil ini tidak dapat dipastikan dan bukan "
            "berarti PTR record tidak ada; coba lagi nanti."
        )

    hostnames = [
        str(record["data"]).rstrip(".")
        for record in result["records"]
        if record.get("type") == "PTR" and record.get("data")
    ]
    if not hostnames:
        # NXDOMAIN atau NOERROR kosong: jawaban final, memang tidak ada.
        return {
            "ip": str(address),
            "hostname": None,
            "status": "Tidak Ditemukan",
            "detail": "",
        }
    return {
        "ip": str(address),
        "hostname": ", ".join(hostnames),
        "status": "Ditemukan",
        "detail": "",
    }
