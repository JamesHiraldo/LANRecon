import ipaddress
import platform
import re
import socket
import subprocess
from typing import List, Optional, Tuple

import psutil
import requests

from .models import NetworkProfile


def _run(cmd: List[str], timeout: int = 4) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (p.stdout or "") + (p.stderr or "")
    except Exception:
        return ""


def _default_gateway() -> Tuple[str, str]:
    system = platform.system().lower()
    if system == "windows":
        out = _run(["route", "print", "0.0.0.0"])
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                return parts[2], parts[3]
    elif system == "darwin":
        gw = _run(["route", "-n", "get", "default"])
        gateway = re.search(r"gateway:\s+(\S+)", gw)
        iface = re.search(r"interface:\s+(\S+)", gw)
        return (gateway.group(1) if gateway else "unknown", iface.group(1) if iface else "unknown")
    else:
        out = _run(["ip", "route", "show", "default"])
        m = re.search(r"default via (\S+) dev (\S+)", out)
        if m:
            return m.group(1), m.group(2)
    return "unknown", "unknown"


def _dns_servers() -> List[str]:
    system = platform.system().lower()
    servers = []
    if system == "windows":
        out = _run(["ipconfig", "/all"])
        reading_dns_continuation = False
        for line in out.splitlines():
            if "DNS Servers" in line:
                servers += re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
                reading_dns_continuation = True
                continue
            if reading_dns_continuation and ":" not in line:
                addresses = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
                if addresses:
                    servers += addresses
                    continue
            if line.strip():
                reading_dns_continuation = False
    else:
        out = _run(["cat", "/etc/resolv.conf"])
        for line in out.splitlines():
            if line.startswith("nameserver"):
                parts = line.split()
                if len(parts) > 1:
                    servers.append(parts[1])
    return list(dict.fromkeys(servers))


def _dns_search_domains() -> List[str]:
    """Return configured DNS suffixes without attempting a dictionary/zone brute force."""
    system = platform.system().lower()
    domains: List[str] = []
    if system == "windows":
        out = _run(["ipconfig", "/all"])
        for line in out.splitlines():
            if "DNS Suffix" in line and ":" in line:
                value = line.split(":", 1)[1].strip().rstrip(".")
                if value:
                    domains.append(value)
    else:
        out = _run(["cat", "/etc/resolv.conf"])
        for line in out.splitlines():
            if line.startswith(("search ", "domain ")):
                domains.extend(value.rstrip(".") for value in line.split()[1:])
    return list(dict.fromkeys(domains))


def _ipv4_routes() -> List[dict]:
    """Collect useful IPv4 routes as topology evidence, not as scan targets."""
    system = platform.system().lower()
    routes = []
    if system == "windows":
        output = _run(["route", "print", "-4"])
        for line in output.splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            try:
                destination = str(ipaddress.IPv4Network(f"{parts[0]}/{parts[1]}", strict=False))
                network = ipaddress.IPv4Network(destination)
                ipaddress.IPv4Address(parts[3])
            except ValueError:
                continue
            if network.prefixlen == 32 or network.is_loopback or network.is_multicast:
                continue
            routes.append({
                "destination": destination,
                "gateway": parts[2].lower(),
                "interface": parts[3],
                "metric": parts[4],
            })
    else:
        output = _run(["ip", "-4", "route", "show"] if system != "darwin" else ["netstat", "-rn", "-f", "inet"])
        for line in output.splitlines():
            parts = line.split()
            if not parts:
                continue
            raw_destination = "0.0.0.0/0" if parts[0] == "default" else parts[0]
            try:
                network = ipaddress.IPv4Network(raw_destination, strict=False)
            except ValueError:
                continue
            if network.prefixlen == 32 or network.is_loopback or network.is_multicast:
                continue
            gateway = parts[parts.index("via") + 1] if "via" in parts and parts.index("via") + 1 < len(parts) else "on-link"
            interface = parts[parts.index("dev") + 1] if "dev" in parts and parts.index("dev") + 1 < len(parts) else "unknown"
            routes.append({"destination": str(network), "gateway": gateway, "interface": interface, "metric": "unknown"})
    unique = {(route["destination"], route["gateway"], route["interface"]): route for route in routes}
    return list(unique.values())


def _public_ip() -> str:
    for url in ["https://api.ipify.org", "https://ifconfig.me/ip"]:
        try:
            r = requests.get(
                url,
                timeout=4,
                allow_redirects=False,
                headers={"User-Agent": "LANRecon-Pro/public-ip-profile"},
            )
            value = r.text.strip()[:64]
            address = ipaddress.ip_address(value)
            if r.ok and not (address.is_private or address.is_loopback or address.is_link_local):
                return str(address)
        except Exception:
            pass
    return "unknown (lookup unavailable)"


def _mac_for_interface(interface: str) -> str:
    addrs = psutil.net_if_addrs().get(interface, [])
    for a in addrs:
        if getattr(a, "family", None) == psutil.AF_LINK:
            return a.address
    return "unknown"


def build_profile(cidr_override: Optional[str] = None, include_public_ip: bool = True) -> NetworkProfile:
    gateway, iface_hint = _default_gateway()
    interface = iface_hint if iface_hint in psutil.net_if_addrs() else "unknown"
    local_ip = "unknown"
    netmask = "unknown"

    # Windows route output identifies the interface by its IPv4 address rather
    # than by its friendly name. Resolve that address back to the psutil name.
    if interface == "unknown" and iface_hint != "unknown":
        for candidate, addrs in psutil.net_if_addrs().items():
            if any(addr.family == socket.AF_INET and addr.address == iface_hint for addr in addrs):
                interface = candidate
                break

    # If the route hint was unavailable, prefer the active interface whose
    # configured network actually contains the default gateway.
    if interface == "unknown" and gateway != "unknown":
        for candidate, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family != socket.AF_INET or not addr.netmask:
                    continue
                try:
                    if ipaddress.IPv4Address(gateway) in ipaddress.IPv4Network(f"{addr.address}/{addr.netmask}", strict=False):
                        interface = candidate
                        break
                except ValueError:
                    continue
            if interface != "unknown":
                break

    if interface != "unknown":
        for addr in psutil.net_if_addrs().get(interface, []):
            if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                local_ip = addr.address
                netmask = addr.netmask or "unknown"
                break

    if local_ip == "unknown":
        stats = psutil.net_if_stats()
        candidates = sorted(
            psutil.net_if_addrs().items(),
            key=lambda item: (
                not stats.get(item[0], None) or not stats[item[0]].isup,
                any(addr.family == socket.AF_INET and addr.address.startswith("169.254.") for addr in item[1]),
            ),
        )
        for iface, addrs in candidates:
            for addr in addrs:
                if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                    interface = iface
                    local_ip = addr.address
                    netmask = addr.netmask or "unknown"
                    break
            if local_ip != "unknown":
                break

    cidr = cidr_override or "unknown"
    if not cidr_override and local_ip != "unknown" and netmask != "unknown":
        cidr = str(ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False))

    return NetworkProfile(
        interface=interface,
        hostname=socket.gethostname(),
        local_ip=local_ip,
        netmask=netmask,
        cidr=cidr,
        gateway=gateway,
        dns_servers=_dns_servers(),
        dns_search_domains=_dns_search_domains(),
        routes=_ipv4_routes(),
        mac_address=_mac_for_interface(interface),
        public_ip=_public_ip() if include_public_ip else "not requested (--no-public-ip)",
        os_hint=f"{platform.system()} {platform.release()}",
    )
