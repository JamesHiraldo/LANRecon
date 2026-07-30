import argparse
import ipaddress
import sys
from typing import Dict, List, Optional

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

from . import __version__
from .arp_inventory import build_arp_inventory
from .discovery import ping_sweep
from .dnsenum import enumerate_local_dns
from .fingerprint import infer_device_type, infer_os_family
from .models import HostResult, NetworkProfile, ScanReport
from .netinfo import build_profile
from .nmaper import has_nmap, nmap_discover, nmap_service_scan, nmap_share_scan
from .plugins import builtin_plugins
from .posture import inspect_local_security, local_security_risks
from .reporter import save_graph, save_json, save_text
from .risks import assess_network_risks, assess_port_risks, assess_share_risks, deduplicate_risks
from .scanner import COMMON_PORTS, socket_scan_many
from .topology import build_topology, neighbor_table
from .webcheck import check_web, web_risks

console = Console()

SEVERITY_STYLES = {
    "critical": "bold white on dark_red",
    "high": "bold bright_red",
    "medium": "bold yellow",
    "low": "bold bright_blue",
    "info": "bold cyan",
}

PLATFORM_STYLES = {
    "windows": "bold bright_blue",
    "linux": "bold bright_green",
    "macOS": "bold bright_magenta",
    "smart/embedded": "bold yellow",
    "unknown": "dim white",
}


def _severity_text(severity: str) -> Text:
    return Text(severity.upper(), style=SEVERITY_STYLES.get(severity.lower(), "bold white"))


def _platform_text(host: HostResult) -> Text:
    text = Text()
    text.append(host.os_family, style=PLATFORM_STYLES.get(host.os_family, "white"))
    text.append(f"\n{host.device_type}", style="dim")
    return text


def parse_ports(raw: str) -> List[int]:
    ports: List[int] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_raw, end_raw = part.split("-", 1)
            start, end = int(start_raw), int(end_raw)
            if start > end:
                raise ValueError(f"invalid descending range: {part}")
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    invalid = [port for port in ports if not 1 <= port <= 65535]
    if invalid:
        raise ValueError(f"ports must be between 1 and 65535: {invalid[0]}")
    return sorted(set(ports))


def print_profile(profile: NetworkProfile) -> None:
    table = Table(title="LANRecon Pro - Network Profile", title_style="bold bright_cyan", header_style="bold cyan", border_style="cyan")
    table.add_column("Field", style="bold bright_cyan")
    table.add_column("Value", style="white")
    for key, value in profile.__dict__.items():
        if key == "routes":
            rendered = "; ".join(f"{route['destination']} via {route['gateway']} ({route['interface']})" for route in value)
        else:
            rendered = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
        table.add_row(key, rendered)
    console.print(table)


def print_hosts(hosts: List[HostResult]) -> None:
    table = Table(
        title="Discovered Assets and Exposed Surfaces",
        title_style="bold bright_cyan",
        header_style="bold cyan",
        border_style="blue",
        row_styles=["", "dim"],
    )
    table.add_column("IP")
    table.add_column("Hostname")
    table.add_column("Roles")
    table.add_column("MAC / Vendor")
    table.add_column("Platform")
    table.add_column("Open Ports")
    table.add_column("Shares")
    table.add_column("Material Risks")
    for host in hosts:
        ports = ", ".join(str(port) for port in host.open_ports) if host.open_ports else "none observed"
        risk_count = sum(risk.severity in {"medium", "high", "critical"} for risk in host.risks)
        material_severities = [risk.severity for risk in host.risks if risk.severity in {"medium", "high", "critical"}]
        worst = next((level for level in ("critical", "high", "medium") if level in material_severities), "info")
        risk_display = _severity_text(worst) if risk_count else Text("0", style="green")
        if risk_count:
            risk_display.append(f" ({risk_count})", style=SEVERITY_STYLES.get(worst, "white"))
        table.add_row(
            Text(host.ip, style="bold bright_white"),
            host.hostname,
            Text(", ".join(host.roles) or "asset", style="bright_magenta" if host.roles else "dim"),
            Text(f"{host.mac_address}\n{host.vendor}", style="bright_cyan"),
            _platform_text(host),
            Text(ports, style="yellow" if host.open_ports else "dim"),
            ", ".join(f"{share.protocol}:{share.name}" for share in host.shares) or "none observed",
            risk_display,
        )
    console.print(table)


def print_host_detail(host: HostResult) -> None:
    console.rule(f"[bold bright_cyan]Device inspection: {host.ip}[/bold bright_cyan]", style="cyan")
    console.print(f"[bold]Name:[/bold] {host.hostname}  [bold]DNS names:[/bold] {', '.join(host.dns_names) or 'none observed'}")
    console.print(f"[bold]Identity:[/bold] {host.device_type} | {host.vendor} | {host.mac_address}")
    console.print(
        f"[bold]OS/platform:[/bold] {host.os_family} | {host.os_guess} | "
        f"confidence={host.os_confidence} | source={host.fingerprint_source}"
    )
    console.print(f"[bold]Roles:[/bold] {', '.join(host.roles) or 'asset'}")
    if host.open_ports:
        service_table = Table(title="Reachable services", title_style="bold cyan", header_style="bold blue", border_style="blue")
        service_table.add_column("Port", style="bold yellow")
        service_table.add_column("Observed service/fingerprint")
        for port, service in host.open_ports.items():
            service_table.add_row(str(port), service)
        console.print(service_table)
    else:
        console.print("No selected TCP services were observed as reachable.")
    if host.route_hops:
        console.print("[bold]Route hops:[/bold] " + " -> ".join(f"{hop.ttl}:{hop.ip}" for hop in host.route_hops))
    if host.shares:
        share_table = Table(title="Discovered SMB/NFS shares", title_style="bold magenta", header_style="bold magenta", border_style="magenta")
        share_table.add_column("Protocol")
        share_table.add_column("Share/export")
        share_table.add_column("Anonymous access")
        share_table.add_column("Allowed clients")
        for share in host.shares:
            share_table.add_row(share.protocol, share.name, share.anonymous_access, share.allowed_clients)
        console.print(share_table)
    if host.risks:
        risk_table = Table(title="Defensive risk indicators (not exploit confirmation)", title_style="bold yellow", header_style="bold yellow", border_style="yellow")
        risk_table.add_column("Severity")
        risk_table.add_column("Finding")
        risk_table.add_column("Evidence")
        risk_table.add_column("Recommendation")
        for risk in host.risks:
            risk_table.add_row(_severity_text(risk.severity), risk.finding, risk.evidence, risk.recommendation)
        console.print(risk_table)


def print_network_risks(report: ScanReport) -> None:
    if not report.network_risks:
        return
    table = Table(title="Network-wide topology and segmentation indicators", title_style="bold yellow", header_style="bold yellow", border_style="yellow")
    table.add_column("Severity")
    table.add_column("Finding")
    table.add_column("Evidence")
    table.add_column("Recommendation")
    for risk in report.network_risks:
        table.add_row(_severity_text(risk.severity), risk.finding, risk.evidence, risk.recommendation)
    console.print(table)


def _in_network(ip: str, network: Optional[ipaddress.IPv4Network]) -> bool:
    try:
        return network is None or ipaddress.IPv4Address(ip) in network
    except ipaddress.AddressValueError:
        return False


def build_hosts(
    profile: NetworkProfile,
    live_ips: List[str],
    nmap_meta: Dict[str, Dict],
    network: Optional[ipaddress.IPv4Network] = None,
    include_infrastructure: bool = True,
) -> List[HostResult]:
    candidates = list(live_ips)
    if include_infrastructure:
        for ip in [profile.local_ip, profile.gateway, *profile.dns_servers]:
            if ip != "unknown" and _in_network(ip, network) and ip not in candidates:
                candidates.append(ip)

    hosts: List[HostResult] = []
    for ip in sorted(set(candidates), key=ipaddress.IPv4Address):
        meta = nmap_meta.get(ip, {})
        roles: List[str] = []
        if ip == profile.local_ip:
            roles.append("local-endpoint")
        if ip == profile.gateway:
            roles.append("gateway")
        if ip in profile.dns_servers:
            roles.append("dns-server")
        hostname = meta.get("hostname") or (profile.hostname if ip == profile.local_ip else "unknown")
        if hostname == "unknown" and ip == profile.gateway:
            hostname = "default-gateway"
        hosts.append(HostResult(
            ip=ip,
            hostname=hostname,
            mac_address=meta.get("mac", profile.mac_address if ip == profile.local_ip else "unknown"),
            vendor=meta.get("vendor", "unknown"),
            roles=roles,
        ))
    return hosts


def _choose_scope(args: argparse.Namespace, profile: NetworkProfile) -> tuple[str, str]:
    if args.inspect:
        return "endpoint", args.inspect
    if args.cidr:
        return "subnet", args.cidr
    scope = args.scope
    if not scope and sys.stdin.isatty():
        scope = Prompt.ask(
            "Inspect only this endpoint or discover the authorized local subnet?",
            choices=["endpoint", "subnet"],
            default="endpoint",
        )
    scope = scope or "endpoint"
    if scope == "endpoint":
        if profile.local_ip == "unknown":
            raise ValueError("could not determine the local endpoint; use --inspect IP or --cidr CIDR")
        return scope, profile.local_ip
    return scope, profile.cidr


def _nmap_consent(args: argparse.Namespace, scope: str, target: str) -> bool:
    installed = has_nmap()
    if args.no_nmap:
        return False
    if args.use_nmap:
        if not installed:
            console.print("[yellow]--use-nmap was requested, but Nmap/python-nmap is unavailable; using safe socket checks.[/yellow]")
        return installed
    if not installed:
        return False
    if not sys.stdin.isatty():
        console.print("[dim]Nmap is available but was not explicitly authorized; it will not run. Use --use-nmap to consent.[/dim]")
        return False
    extras = []
    if getattr(args, "os_detect", False):
        extras.append("OS fingerprinting")
    if getattr(args, "trace_routes", False):
        extras.append("traceroute")
    if getattr(args, "share_enum", False):
        extras.append("anonymous SMB/NFS share enumeration")
    detail = f" including {', '.join(extras)}" if extras else ""
    return Confirm.ask(f"Use Nmap for this authorized {scope} inspection ({target}){detail}?", default=False)


def _same_broadcast_domain(profile: NetworkProfile, network: ipaddress.IPv4Network) -> bool:
    try:
        local_network = ipaddress.IPv4Network(profile.cidr, strict=False)
        return profile.local_ip != "unknown" and ipaddress.IPv4Address(profile.local_ip) in network and network.overlaps(local_network)
    except ValueError:
        return False


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="LANRecon Pro: consent-gated, authorized LAN inventory, topology, DNS, and defensive risk mapping."
    )
    parser.add_argument("--version", action="version", version=f"LANRecon Pro {__version__}")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--auto", action="store_true", help="Profile the current LAN; choose endpoint or subnet scope interactively.")
    source.add_argument("--cidr", help="Inspect an explicitly authorized private CIDR, e.g. 192.168.1.0/24.")
    source.add_argument("--inspect", metavar="PRIVATE_IP", help="Inspect one private workstation or device.")
    parser.add_argument("--scope", choices=["endpoint", "subnet"], help="With --auto, skip the scope prompt (default: endpoint when unattended).")
    parser.add_argument("--ports", default="", help="TCP port list/ranges, e.g. 22,80,443,8000-8100.")
    parser.add_argument("--top-ports", type=int, default=0, help="Nmap top-port count after explicit consent.")
    parser.add_argument("--os-detect", action="store_true", help="Request Nmap OS fingerprinting; may require elevated Npcap/root privileges.")
    parser.add_argument("--trace-routes", action="store_true", help="Request Nmap traceroute and add observed hops to topology.")
    parser.add_argument("--share-enum", action="store_true", help="Explicitly request anonymous/guest SMB and NFS share enumeration with Nmap NSE.")
    parser.add_argument("--web-check", action="store_true", help="Check common web paths on discovered web services.")
    parser.add_argument("--graph", action="store_true", help="Generate an interactive evidence-labelled HTML topology graph.")
    nmap_group = parser.add_mutually_exclusive_group()
    nmap_group.add_argument("--use-nmap", action="store_true", help="Explicitly authorize Nmap for this run; required for unattended Nmap use.")
    nmap_group.add_argument("--no-nmap", action="store_true", help="Do not prompt for or use Nmap.")
    parser.add_argument("--public-ip", action="store_true", help="Opt in to contacting an external service to identify the public IP.")
    parser.add_argument("--max-hosts", type=int, default=512, help="Pre-scan safety cap for subnet addresses (default: 512).")
    parser.add_argument("--output-dir", default="reports", help="Directory for JSON, text, and graph reports.")
    parser.add_argument("--list-plugins", action="store_true", help="List defensive risk plugins and exit.")
    parser.add_argument("--no-plugins", action="store_true", help="Disable built-in defensive risk plugins.")
    args = parser.parse_args()
    args._parser = parser
    return args


def main() -> None:
    args = _parse_args()
    parser = args._parser
    plugins = builtin_plugins()
    if args.list_plugins:
        table = Table(title="LANRecon Pro Plugins")
        table.add_column("Plugin")
        table.add_column("Purpose")
        for name, plugin in plugins.items():
            table.add_row(name, (plugin.__doc__ or "Defensive risk checks").strip().splitlines()[0])
        console.print(table)
        return

    if not any((args.auto, args.cidr, args.inspect)):
        parser.error("use --auto, --cidr, or --inspect PRIVATE_IP")
    if args.scope and not args.auto:
        parser.error("--scope is only valid with --auto")
    if args.max_hosts < 1:
        parser.error("--max-hosts must be positive")
    if not 0 <= args.top_ports <= 65535:
        parser.error("--top-ports must be between 0 and 65535")
    if args.no_nmap and any((args.os_detect, args.trace_routes, args.share_enum)):
        parser.error("--os-detect, --trace-routes, and --share-enum require Nmap consent and cannot be combined with --no-nmap")
    try:
        ports = parse_ports(args.ports) if args.ports else COMMON_PORTS
    except ValueError as exc:
        parser.error(str(exc))

    profile = build_profile(args.cidr, include_public_ip=args.public_ip)
    try:
        scope, target = _choose_scope(args, profile)
    except ValueError as exc:
        parser.error(str(exc))
    if target == "unknown":
        parser.error("could not determine subnet; use --cidr manually")

    try:
        if scope == "subnet":
            network = ipaddress.IPv4Network(target, strict=False)
            usable = network.num_addresses - (2 if network.prefixlen <= 30 else 0)
            if usable > args.max_hosts:
                parser.error(f"scope contains {usable} usable addresses, above --max-hosts {args.max_hosts}; narrow it or raise the cap intentionally")
            if not network.is_private:
                parser.error("LANRecon Pro only accepts private/link-local subnet scopes")
        else:
            endpoint = ipaddress.IPv4Address(target)
            if not (endpoint.is_private or endpoint.is_link_local or endpoint.is_loopback):
                parser.error("--inspect is limited to private/link-local endpoints")
            network = ipaddress.IPv4Network(f"{target}/32")
    except ValueError as exc:
        parser.error(f"invalid target: {exc}")

    console.print(Panel.fit(
        f"[bold bright_cyan]LANRecon Pro {__version__}[/bold bright_cyan]\n"
        "[white]Authorized LAN inventory and defensive risk mapping[/white]",
        border_style="bright_cyan",
    ))
    print_profile(profile)
    nmap_enabled = _nmap_consent(args, scope, target)
    nmap_meta: Dict[str, Dict] = {}

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), BarColumn(), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task("Discovering authorized assets", total=None)
        if scope == "endpoint":
            live_ips = [target]
        else:
            live_ips: List[str] = []
            if nmap_enabled:
                for discovered in nmap_discover(str(network), arp_scan=_same_broadcast_domain(profile, network)):
                    nmap_meta[discovered["ip"]] = discovered
                live_ips = sorted(nmap_meta, key=ipaddress.IPv4Address)
            if not live_ips:
                live_ips = ping_sweep(str(network), max_hosts=args.max_hosts)
        progress.update(task, total=1, completed=1)

    neighbor_snapshot = neighbor_table()
    arp_entries = build_arp_inventory(str(network), neighbor_snapshot, nmap_meta.values())
    if scope == "subnet":
        for entry in arp_entries:
            if entry.ip not in live_ips:
                live_ips.append(entry.ip)
            nmap_meta.setdefault(entry.ip, {
                "ip": entry.ip,
                "hostname": "unknown",
                "mac": entry.mac_address,
                "vendor": entry.vendor,
            })

    hosts = build_hosts(profile, live_ips, nmap_meta, network, include_infrastructure=scope == "subnet")
    targets = [host.ip for host in hosts]
    console.print(f"[cyan]Inspecting {len(targets)} asset(s). Nmap explicitly authorized: {nmap_enabled}[/cyan]")

    service_results: Dict[str, Dict] = {}
    if nmap_enabled:
        service_results = nmap_service_scan(
            targets,
            ports=",".join(map(str, ports)),
            top_ports=args.top_ports,
            os_detect=args.os_detect,
            trace_routes=args.trace_routes,
        )
    missing = [ip for ip in targets if ip not in service_results]
    if missing:
        socket_results = socket_scan_many(missing, ports)
        service_results.update({ip: {"open_ports": result, "os_guess": "unknown"} for ip, result in socket_results.items()})

    if any((args.os_detect, args.trace_routes, args.share_enum)) and not nmap_enabled:
        console.print("[yellow]Requested Nmap-only fingerprint/share/route features were skipped because Nmap was not authorized.[/yellow]")
    share_results = nmap_share_scan(targets) if args.share_enum and nmap_enabled else {}

    final_neighbors = neighbor_table()
    arp_entries = build_arp_inventory(str(network), final_neighbors, nmap_meta.values())
    arp_by_ip = {entry.ip: entry for entry in arp_entries}
    local_posture = inspect_local_security()
    for host in hosts:
        service = service_results.get(host.ip, {})
        arp_entry = arp_by_ip.get(host.ip)
        if arp_entry:
            host.mac_address = arp_entry.mac_address
            if host.vendor == "unknown":
                host.vendor = arp_entry.vendor
        host.open_ports = dict(sorted((service.get("open_ports") or {}).items()))
        host.os_guess = service.get("os_guess", "unknown")
        host.route_hops = service.get("route_hops", [])
        host.shares = share_results.get(host.ip, [])
        if host.ip == profile.local_ip and host.os_guess == "unknown":
            host.os_guess = profile.os_hint
            host.os_family, host.os_confidence, host.fingerprint_source = infer_os_family(host.os_guess, host.vendor, host.open_ports, host.hostname)
            host.fingerprint_source = "local operating system"
        else:
            host.os_family, host.os_confidence, host.fingerprint_source = infer_os_family(host.os_guess, host.vendor, host.open_ports, host.hostname)
            accuracy = service.get("os_accuracy", "unknown")
            if str(accuracy).isdigit() and int(accuracy) < 85 and host.os_confidence == "high":
                host.os_confidence = "medium"
            if accuracy != "unknown" and host.os_guess != "unknown":
                host.fingerprint_source += f" ({accuracy}% match)"
        host.device_type = infer_device_type(host.ip, profile.gateway, host.vendor, host.open_ports, host.hostname, host.os_guess)
        host.risks.extend(assess_port_risks(host.ip, host.open_ports))
        host.risks.extend(assess_share_risks(host.ip, host.shares))
        if args.web_check:
            host.web_findings = check_web(host.ip, host.open_ports)
            host.risks.extend(web_risks(host.web_findings))
        if not args.no_plugins:
            for plugin in plugins.values():
                host.risks.extend(plugin(host, profile))
        if host.ip == profile.local_ip:
            host.risks.extend(local_security_risks(host.ip, local_posture))
        host.risks = deduplicate_risks(host.risks)

    dns_records = enumerate_local_dns(hosts, profile)
    topology_links = build_topology(profile, hosts, neighbor_table())
    network_risks = assess_network_risks(hosts, profile, topology_links)
    summary = {
        "hosts_discovered": len(hosts),
        "hosts_with_open_ports": sum(bool(host.open_ports) for host in hosts),
        "risk_findings": sum(len(host.risks) for host in hosts),
        "high_or_critical_findings": sum(risk.severity in {"high", "critical"} for host in hosts for risk in host.risks),
        "web_findings": sum(len(host.web_findings) for host in hosts),
        "dns_records": len(dns_records),
        "topology_links": len(topology_links),
        "network_risk_findings": len(network_risks),
        "arp_mac_addresses": len(arp_entries),
        "shares_discovered": sum(len(host.shares) for host in hosts),
        "os_fingerprints": sum(host.os_family != "unknown" for host in hosts),
        "observed_route_hops": sum(len(host.route_hops) for host in hosts),
    }
    report = ScanReport(
        profile=profile,
        hosts=hosts,
        summary=summary,
        dns_records=dns_records,
        topology_links=topology_links,
        local_security=local_posture,
        network_risks=network_risks,
        arp_entries=arp_entries,
        scan_options={
            "scope": scope,
            "target": str(network),
            "nmap_authorized": nmap_enabled,
            "arp_inventory": "Nmap -PR plus OS neighbor cache" if scope == "subnet" and nmap_enabled and _same_broadcast_domain(profile, network) else "OS neighbor cache populated by bounded discovery",
            "os_detection_requested": args.os_detect,
            "traceroute_requested": args.trace_routes,
            "share_enumeration_requested": args.share_enum,
            "share_credentials_supplied": False,
        },
    )

    print_hosts(hosts)
    print_network_risks(report)
    if scope == "endpoint" and hosts:
        print_host_detail(hosts[0])
    json_path = save_json(report, args.output_dir)
    text_path = save_text(report, args.output_dir)
    console.print(f"[green]Saved JSON report:[/green] {json_path}")
    console.print(f"[green]Saved text report:[/green] {text_path}")
    if args.graph:
        graph_path = save_graph(report, args.output_dir)
        console.print(f"[green]Saved interactive topology graph:[/green] {graph_path}")
    console.print("[dim]Findings are defensive indicators based on observed exposure; validate before treating them as confirmed vulnerabilities.[/dim]")


if __name__ == "__main__":
    main()
