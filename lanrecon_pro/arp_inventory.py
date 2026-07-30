import ipaddress
import re
import shutil
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable, List

from .models import ARPEntry


def normalize_mac(mac: str) -> str:
    compact = re.sub(r"[^0-9A-Fa-f]", "", mac)
    if len(compact) != 12:
        return "unknown"
    return ":".join(compact[index:index + 2] for index in range(0, 12, 2)).lower()


@lru_cache(maxsize=1)
def _oui_database() -> Dict[str, str]:
    """Load Nmap's local IEEE-derived OUI file without executing Nmap."""
    executable = shutil.which("nmap")
    if not executable:
        return {}
    candidates = [
        Path(executable).with_name("nmap-mac-prefixes"),
        Path(executable).parent.parent / "share" / "nmap" / "nmap-mac-prefixes",
    ]
    database: Dict[str, str] = {}
    for path in candidates:
        if not path.is_file():
            continue
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line or line.startswith("#"):
                    continue
                prefix, _, vendor = line.partition(" ")
                if re.fullmatch(r"[0-9A-Fa-f]{6}", prefix) and vendor.strip():
                    database[prefix.upper()] = vendor.strip()
            break
        except OSError:
            continue
    return database


def vendor_for_mac(mac: str) -> str:
    normalized = normalize_mac(mac)
    if normalized == "unknown":
        return "unknown"
    return _oui_database().get(normalized.replace(":", "")[:6].upper(), "unknown")


def build_arp_inventory(
    cidr: str,
    neighbors: Dict[str, str],
    nmap_metadata: Iterable[Dict[str, str]] = (),
) -> List[ARPEntry]:
    network = ipaddress.IPv4Network(cidr, strict=False)
    entries: Dict[str, ARPEntry] = {}
    for ip, mac in neighbors.items():
        try:
            address = ipaddress.IPv4Address(ip)
        except ipaddress.AddressValueError:
            continue
        normalized = normalize_mac(mac)
        if address not in network or normalized == "unknown" or normalized in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
            continue
        entries[ip] = ARPEntry(ip, normalized, vendor_for_mac(normalized))

    for metadata in nmap_metadata:
        ip = metadata.get("ip", "unknown")
        mac = normalize_mac(metadata.get("mac", "unknown"))
        try:
            in_scope = ipaddress.IPv4Address(ip) in network
        except ipaddress.AddressValueError:
            in_scope = False
        if not in_scope or mac == "unknown":
            continue
        vendor = metadata.get("vendor", "unknown")
        if not vendor or vendor == "unknown":
            vendor = vendor_for_mac(mac)
        entries[ip] = ARPEntry(
            ip=ip,
            mac_address=mac,
            vendor=vendor,
            source="Nmap ARP discovery",
        )
    return sorted(entries.values(), key=lambda entry: ipaddress.IPv4Address(entry.ip))
