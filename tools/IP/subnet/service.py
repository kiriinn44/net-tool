import ipaddress

def hitung_subnet(cidr: str):
    net = ipaddress.ip_network(cidr, strict=False)
    return {
        "input": cidr,
        "network": str(net.network_address),
        "broadcast": str(net.broadcast_address),
        "netmask": str(net.netmask),
        "jumlah_host": net.num_addresses - 2,
        "range": f"{net.network_address + 1} - {net.broadcast_address - 1}",
        "binary": ".".join(f"{int(x):08b}" for x in str(net.network_address).split(".")),
        "is_private": "Private (Lokal)" if net.is_private else "Public (Internet)",
    }