import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Iterable, List

COMMON_PORTS = [
    21,22,23,25,53,67,68,80,110,111,123,135,137,138,139,143,161,389,443,445,
    465,500,515,548,587,631,636,873,902,993,995,1433,1521,1723,1883,2049,2375,
    2376,3000,3306,3389,5000,5432,5900,5985,5986,6379,8000,8080,8081,8443,8888,9000,9200,9300,11211,27017
]

SERVICE_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    135: "msrpc", 139: "netbios", 443: "https", 445: "smb", 548: "afp",
    631: "ipp/printer", 1433: "mssql", 1883: "mqtt", 2049: "nfs",
    2375: "docker-api", 2376: "docker-api-tls", 3306: "mysql", 3389: "rdp",
    5000: "upnp/http", 5432: "postgres", 5900: "vnc", 5985: "winrm-http",
    5986: "winrm-https", 6379: "redis", 8080: "http-proxy", 8443: "https-alt",
    9200: "elasticsearch", 11211: "memcached", 27017: "mongodb"
}


def scan_port(ip: str, port: int, timeout: float = 0.55) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, port)) == 0
    except Exception:
        return False


def socket_scan_host(ip: str, ports: Iterable[int], workers: int = 64) -> Dict[int, str]:
    found: Dict[int, str] = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(scan_port, ip, p): p for p in ports}
        for fut in as_completed(futs):
            port = futs[fut]
            if fut.result():
                found[port] = SERVICE_HINTS.get(port, "open")
    return dict(sorted(found.items()))


def socket_scan_many(ips: List[str], ports: Iterable[int], workers: int = 32) -> Dict[str, Dict[int, str]]:
    results = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(socket_scan_host, ip, ports): ip for ip in ips}
        for fut in as_completed(futs):
            ip = futs[fut]
            results[ip] = fut.result()
    return results
