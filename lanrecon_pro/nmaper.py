import shutil
import re
from typing import Dict, List

from .models import RouteHop, ShareFinding

try:
    import nmap
except Exception:
    nmap = None


def has_nmap() -> bool:
    return bool(shutil.which("nmap")) and nmap is not None


def nmap_discover(cidr: str, arp_scan: bool = True) -> List[Dict[str, str]]:
    if not has_nmap():
        return []
    scanner = nmap.PortScanner()
    try:
        arp_argument = " -PR" if arp_scan else ""
        scanner.scan(hosts=cidr, arguments=f"-sn{arp_argument} -T3 --max-retries 1 --host-timeout 10s", timeout=180)
    except Exception:
        return []
    results = []
    for host in scanner.all_hosts():
        addrs = scanner[host].get("addresses", {})
        vendor_map = scanner[host].get("vendor", {})
        mac = addrs.get("mac", "unknown")
        results.append({
            "ip": addrs.get("ipv4", host),
            "hostname": scanner[host].hostname() or "unknown",
            "mac": mac,
            "vendor": vendor_map.get(mac, "unknown") if mac != "unknown" else "unknown",
        })
    return results


def nmap_service_scan(
    targets: List[str],
    ports: str,
    top_ports: int = 0,
    os_detect: bool = False,
    trace_routes: bool = False,
) -> Dict[str, Dict]:
    if not has_nmap() or not targets:
        return {}
    scanner = nmap.PortScanner()
    target_expr = " ".join(targets)
    if top_ports:
        base_args = f"--top-ports {top_ports} -sV --version-light -T3 --max-retries 1 --host-timeout 45s"
    else:
        base_args = f"-p {ports} -sV --version-light -T3 --max-retries 1 --host-timeout 45s"
    args = base_args
    if os_detect:
        args += " -O --osscan-limit --max-os-tries 1"
    if trace_routes:
        args += " --traceroute"
    try:
        scanner.scan(hosts=target_expr, arguments=args, timeout=min(1800, max(180, 20 * len(targets))))
    except Exception:
        if not (os_detect or trace_routes):
            return {}
        scanner = nmap.PortScanner()
        try:
            scanner.scan(hosts=target_expr, arguments=base_args, timeout=min(1800, max(180, 20 * len(targets))))
        except Exception:
            return {}
    out = {}
    for host in scanner.all_hosts():
        h = scanner[host]
        open_ports = {}
        service_details = {}
        for proto in h.all_protocols():
            for port in h[proto].keys():
                pdata = h[proto][port]
                if pdata.get("state") == "open":
                    product = pdata.get("product", "")
                    version = pdata.get("version", "")
                    name = pdata.get("name", "unknown")
                    open_ports[int(port)] = " ".join(x for x in [name, product, version] if x).strip()
                    raw_cpe = pdata.get("cpe", "")
                    cpe = ",".join(map(str, raw_cpe)) if isinstance(raw_cpe, list) else str(raw_cpe or "")
                    service_details[int(port)] = {
                        "protocol": str(proto),
                        "name": str(name),
                        "product": str(product),
                        "version": str(version),
                        "extra_info": str(pdata.get("extrainfo", "")),
                        "cpe": cpe,
                    }
        os_guess = "unknown"
        os_accuracy = "unknown"
        if "osmatch" in h and h["osmatch"]:
            os_guess = h["osmatch"][0].get("name", "unknown")
            os_accuracy = str(h["osmatch"][0].get("accuracy", "unknown"))
        route_hops = []
        for hop in (h.get("trace", {}) or {}).get("hops", []):
            try:
                ttl = int(hop.get("ttl", len(route_hops) + 1))
            except (TypeError, ValueError):
                ttl = len(route_hops) + 1
            route_hops.append(RouteHop(
                ttl=ttl,
                ip=hop.get("ipaddr", "unknown"),
                hostname=hop.get("host", "unknown") or "unknown",
                rtt_ms=str(hop.get("rtt", "unknown")),
            ))
        out[host] = {
            "open_ports": open_ports,
            "service_details": service_details,
            "os_guess": os_guess,
            "os_accuracy": os_accuracy,
            "route_hops": route_hops,
        }
    return out


def _parse_smb_shares(output: str) -> List[ShareFinding]:
    shares: List[ShareFinding] = []
    current = None
    field_names = {"account_used", "type", "comment", "users", "max users", "path", "anonymous access", "current user access", "warning", "note"}
    raw_lines = output.splitlines()
    for index, raw_line in enumerate(raw_lines):
        line = raw_line.strip().lstrip("|_").strip()
        if not line:
            continue
        candidate = line[:-1].strip() if line.endswith(":") else ""
        if not candidate and ":" not in line and index + 1 < len(raw_lines):
            next_line = raw_lines[index + 1].strip().lstrip("|_").strip().lower()
            if any(next_line.startswith(f"{field}:") for field in ("type", "comment", "anonymous access", "warning")):
                candidate = line
        candidate_key = candidate.lower()
        if candidate and candidate_key not in field_names and not candidate_key.startswith(("error", "couldn't")):
            name = candidate.rsplit("\\", 1)[-1]
            current = ShareFinding(protocol="SMB", name=name, evidence="Nmap smb-enum-shares anonymous/guest probe")
            shares.append(current)
            continue
        if current is None or ":" not in line:
            continue
        key, value = (part.strip() for part in line.split(":", 1))
        if key.lower() == "type":
            current.share_type = value or "unknown"
        elif key.lower() == "anonymous access":
            current.anonymous_access = value or "unknown"
    unique = {(share.protocol, share.name): share for share in shares if share.name}
    return list(unique.values())


def _parse_nfs_shares(output: str) -> List[ShareFinding]:
    shares: List[ShareFinding] = []
    for raw_line in output.splitlines():
        line = raw_line.strip().lstrip("|_").strip()
        match = re.match(r"^(/\S+)(?:\s+(.*))?$", line)
        if not match:
            continue
        path, clients = match.group(1), (match.group(2) or "unknown")
        shares.append(ShareFinding(
            protocol="NFS",
            name=path,
            share_type="NFS export",
            allowed_clients=clients,
            evidence="Nmap nfs-showmount export listing",
        ))
    unique = {(share.protocol, share.name, share.allowed_clients): share for share in shares}
    return list(unique.values())


def nmap_share_scan(targets: List[str]) -> Dict[str, List[ShareFinding]]:
    """Enumerate SMB/NFS shares with fixed NSE scripts and no supplied credentials."""
    if not has_nmap() or not targets:
        return {}
    scanner = nmap.PortScanner()
    arguments = (
        "-sV -p 111,139,445 --script smb-enum-shares,nfs-showmount "
        "--script-timeout 45s -T3 --max-retries 1 --host-timeout 90s"
    )
    try:
        scanner.scan(hosts=" ".join(targets), arguments=arguments, timeout=min(900, max(180, 10 * len(targets))))
    except Exception:
        return {}
    findings: Dict[str, List[ShareFinding]] = {}
    for host in scanner.all_hosts():
        host_findings: List[ShareFinding] = []
        host_data = scanner[host]
        for script in host_data.get("hostscript", []) or []:
            if script.get("id") == "smb-enum-shares":
                host_findings.extend(_parse_smb_shares(script.get("output", "")))
            elif script.get("id") == "nfs-showmount":
                host_findings.extend(_parse_nfs_shares(script.get("output", "")))
        for protocol in host_data.all_protocols():
            for port_data in host_data[protocol].values():
                scripts = port_data.get("script", {}) or {}
                if "smb-enum-shares" in scripts:
                    host_findings.extend(_parse_smb_shares(scripts["smb-enum-shares"]))
                if "nfs-showmount" in scripts:
                    host_findings.extend(_parse_nfs_shares(scripts["nfs-showmount"]))
        unique = {(share.protocol, share.name): share for share in host_findings}
        if unique:
            findings[host] = list(unique.values())
    return findings
