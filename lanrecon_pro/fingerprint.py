from typing import Dict, Tuple

PHONE_HINT_PORTS = {62078, 5353}
ROUTER_PORTS = {53, 67, 80, 443, 5000, 1900, 8080, 8443}
WINDOWS_PORTS = {135, 139, 445, 3389, 5985, 5986}
LINUX_SERVER_PORTS = {22, 111, 2049, 3306, 5432, 6379, 9200}
PRINTER_PORTS = {515, 631, 9100}
IOT_PORTS = {23, 80, 443, 5000, 8080, 8443, 1883}

VENDOR_HINTS = {
    "apple": "phone/mac/apple-device",
    "samsung": "phone/iot/samsung-device",
    "google": "phone/iot/google-device",
    "amazon": "iot/amazon-device",
    "roku": "iot/media-device",
    "hp": "printer/pc",
    "epson": "printer",
    "brother": "printer",
    "canon": "printer",
    "ubiquiti": "network-device",
    "netgear": "router/network-device",
    "asus": "router/network-device",
    "arris": "router/modem",
    "cisco": "network-device",
    "synology": "nas/server",
    "qnap": "nas/server",
}


def infer_os_family(
    os_guess: str,
    vendor: str,
    ports: Dict[int, str],
    hostname: str = "",
) -> Tuple[str, str, str]:
    """Map observed evidence into broad OS categories with explicit confidence."""
    nmap_hint = os_guess.lower()
    passive_hint = f"{vendor} {hostname} {' '.join(ports.values())}".lower()
    if os_guess != "unknown":
        if any(token in nmap_hint for token in ("windows", "microsoft")):
            return "windows", "high", "Nmap OS/service fingerprint"
        if any(token in nmap_hint for token in ("mac os", "macos", "darwin")):
            return "macOS", "high", "Nmap OS fingerprint"
        if any(token in nmap_hint for token in ("linux", "unix", "freebsd", "openbsd")):
            if any(token in nmap_hint for token in ("openwrt", "router", "embedded", "printer", "camera")):
                return "smart/embedded", "high", "Nmap OS fingerprint"
            return "linux", "high", "Nmap OS fingerprint"
        if any(token in nmap_hint for token in ("android", "ios", "iphone", "embedded", "printer", "camera", "router")):
            return "smart/embedded", "high", "Nmap OS fingerprint"

    if set(ports) & WINDOWS_PORTS or any(token in passive_hint for token in ("microsoft", "windows")):
        return "windows", "medium", "reachable Windows service heuristic"
    if any(token in passive_hint for token in ("iphone", "ipad", "android", "samsung", "roku", "amazon", "camera", "thermostat")):
        return "smart/embedded", "medium", "vendor/hostname heuristic"
    if "apple" in passive_hint or any(token in passive_hint for token in ("macbook", "imac")):
        return "macOS", "medium", "vendor/hostname heuristic"
    if set(ports) & {111, 2049, 3306, 5432, 6379, 9200}:
        return "linux", "medium", "reachable service heuristic"
    if any(token in passive_hint for token in VENDOR_HINTS if VENDOR_HINTS[token].startswith(("router", "network", "iot"))):
        return "smart/embedded", "medium", "network-device vendor heuristic"
    return "unknown", "low", "insufficient passive evidence"


def infer_device_type(ip: str, gateway: str, vendor: str, ports: Dict[int, str], hostname: str = "", os_guess: str = "unknown") -> str:
    pset = set(ports.keys())
    lower = f"{vendor} {hostname}".lower()
    os_family, _, _ = infer_os_family(os_guess, vendor, ports, hostname)
    if ip == gateway:
        return "router/gateway"
    if os_family == "windows":
        return "windows-workstation/server"
    if os_family == "linux":
        return "linux-workstation/server"
    if os_family == "macOS":
        return "mac/apple-device"
    if os_family == "smart/embedded":
        return "smart/embedded-device"
    for k, v in VENDOR_HINTS.items():
        if k in lower:
            if "printer" in v and pset & PRINTER_PORTS:
                return "printer"
            return v
    if pset & PRINTER_PORTS:
        return "printer"
    if pset & WINDOWS_PORTS:
        return "windows-host/server"
    if pset & LINUX_SERVER_PORTS:
        return "linux/server/nas"
    if pset & IOT_PORTS and len(pset) <= 5:
        return "iot/embedded-device"
    if pset & ROUTER_PORTS and len(pset) <= 8:
        return "network-device/router-like"
    if not ports:
        return "client/mobile/unknown"
    return "host"
