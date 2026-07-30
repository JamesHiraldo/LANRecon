import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Iterable, List

from .models import DNSRecord, HostResult, NetworkProfile


def _records_for_host(host: HostResult) -> List[DNSRecord]:
    records: List[DNSRecord] = []
    try:
        primary, aliases, addresses = socket.gethostbyaddr(host.ip)
        names = list(dict.fromkeys([primary, *aliases]))
        host.hostname = primary or host.hostname
        host.dns_names = names
        records.extend(DNSRecord(name=name, record_type="PTR", value=host.ip) for name in names)
        for name in names:
            try:
                for address in socket.gethostbyname_ex(name)[2]:
                    records.append(DNSRecord(name=name, record_type="A", value=address))
            except (socket.herror, socket.gaierror, TimeoutError):
                pass
    except (socket.herror, socket.gaierror, TimeoutError):
        if host.hostname not in {"", "unknown"}:
            host.dns_names = [host.hostname]
            records.append(DNSRecord(name=host.hostname, record_type="observed-name", value=host.ip, source="discovery"))
    return records


def enumerate_local_dns(hosts: Iterable[HostResult], profile: NetworkProfile, workers: int = 32) -> List[DNSRecord]:
    """Enumerate names for discovered assets through the configured system resolver.

    This deliberately avoids zone transfers and name-dictionary brute forcing. The
    result describes names the local resolver already exposes for known assets.
    """
    records: List[DNSRecord] = []
    host_list = list(hosts)
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(host_list) or 1))) as executor:
        futures = {executor.submit(_records_for_host, host): host for host in host_list}
        for future in as_completed(futures):
            try:
                records.extend(future.result())
            except Exception:
                continue

    if profile.local_ip != "unknown":
        records.append(DNSRecord(profile.hostname, "local-host", profile.local_ip, "local system"))
    for server in profile.dns_servers:
        records.append(DNSRecord(server, "resolver", server, "network configuration"))

    unique = {(r.name.lower(), r.record_type, r.value, r.source): r for r in records}
    return sorted(unique.values(), key=lambda r: (r.name.lower(), r.record_type, r.value))
