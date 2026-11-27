import ipaddress
def konversi(ip: str):
    obj = ipaddress.ip_address(ip)
    return {
        "ip": ip,
        "binary": ".".join(f"{int(x):08b}" for x in ip.split(".")) if obj.version == 4 else obj.compressed,
        "hex": ".".join(f"{int(x):02x}" for x in ip.split(".")) if obj.version == 4 else obj.compressed,
        "versi": f"IPv{obj.version}",
        "is_private": "Private" if obj.is_private else "Public",
    }