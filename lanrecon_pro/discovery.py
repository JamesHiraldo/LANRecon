import ipaddress
import platform
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Iterable, List, Set


def _ping_cmd(ip: str) -> List[str]:
    if platform.system().lower() == "windows":
        return ["ping", "-n", "1", "-w", "700", ip]
    return ["ping", "-c", "1", "-W", "1", ip]


def ping_host(ip: str) -> bool:
    try:
        p = subprocess.run(_ping_cmd(ip), capture_output=True, text=True, timeout=2)
        return p.returncode == 0
    except Exception:
        return False


def ping_sweep(cidr: str, workers: int = 128, max_hosts: int = 512) -> List[str]:
    net = ipaddress.IPv4Network(cidr, strict=False)
    hosts = [str(h) for h in net.hosts()]
    if len(hosts) > max_hosts:
        raise ValueError(f"scan scope has {len(hosts)} usable addresses; safety cap is {max_hosts}")
    live: Set[str] = set()
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(ping_host, ip): ip for ip in hosts}
        for fut in as_completed(futs):
            if fut.result():
                live.add(futs[fut])
    return sorted(live, key=lambda x: tuple(map(int, x.split("."))))


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "unknown"
