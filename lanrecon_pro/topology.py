import platform
import re
import subprocess
from typing import Dict, Iterable, List

from .models import HostResult, NetworkProfile, TopologyLink


def _run(command: List[str], timeout: int = 5) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        return (result.stdout or "") + (result.stderr or "")
    except Exception:
        return ""


def neighbor_table() -> Dict[str, str]:
    """Read the OS neighbor/ARP cache. Values are IP -> link-layer address."""
    if platform.system().lower() == "windows":
        output = _run(["arp", "-a"])
    else:
        output = _run(["ip", "neigh", "show"])
        if not output:
            output = _run(["arp", "-an"])
    neighbors: Dict[str, str] = {}
    for line in output.splitlines():
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
        macs = re.findall(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b", line)
        if ips and macs:
            neighbors[ips[0]] = macs[0].replace("-", ":").lower()
    return neighbors


def build_topology(profile: NetworkProfile, hosts: Iterable[HostResult], neighbors: Dict[str, str]) -> List[TopologyLink]:
    links: List[TopologyLink] = []
    local = profile.local_ip
    gateway = profile.gateway
    host_list = list(hosts)

    if local != "unknown" and gateway != "unknown" and local != gateway:
        links.append(TopologyLink(local, gateway, "default route", "operating-system route table", "high"))

    for host in host_list:
        if host.ip == local:
            continue
        if host.ip in neighbors:
            links.append(TopologyLink(local, host.ip, "layer-2 neighbor", f"neighbor cache MAC {neighbors[host.ip]}", "high"))
        elif gateway != "unknown" and host.ip != gateway:
            links.append(TopologyLink(gateway, host.ip, "subnet inventory grouping", "visual grouping inferred from scan scope; not a routed or physical path", "low"))

        if host.route_hops and local != "unknown":
            previous = local
            for hop in sorted(host.route_hops, key=lambda item: item.ttl):
                if hop.ip == "unknown" or hop.ip == previous:
                    continue
                links.append(TopologyLink(
                    previous,
                    hop.ip,
                    "observed traceroute hop",
                    f"TTL {hop.ttl}, RTT {hop.rtt_ms} ms, hostname {hop.hostname}",
                    "high",
                ))
                previous = hop.ip
            if previous not in {local, host.ip}:
                links.append(TopologyLink(previous, host.ip, "traceroute destination", "Nmap traceroute result", "high"))

    for dns_server in profile.dns_servers:
        if local != "unknown" and dns_server != local:
            links.append(TopologyLink(local, dns_server, "DNS resolver", "operating-system network configuration", "high"))

    for route in profile.routes:
        destination = route.get("destination", "unknown")
        if destination in {"unknown", "0.0.0.0/0"} or local == "unknown":
            continue
        route_node = f"network:{destination}"
        via = route.get("gateway", "on-link")
        source = via if via not in {"on-link", "unknown", "0.0.0.0"} else local
        links.append(TopologyLink(
            source,
            route_node,
            "configured IPv4 route",
            f"interface {route.get('interface', 'unknown')}, gateway {via}",
            "high",
        ))

    unique = {(link.source, link.target, link.relationship): link for link in links}
    return list(unique.values())
