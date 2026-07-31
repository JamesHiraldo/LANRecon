import argparse
import ipaddress
import json
import platform
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Dict, List, Optional

import psutil

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

from . import __version__
from .arp_inventory import build_arp_inventory
from .cves import assess_cve_candidates
from .discovery import ping_sweep
from .dnsenum import enumerate_local_dns
from .fingerprint import infer_device_type, infer_os_family
from .models import HostResult, NetworkProfile, ScanReport
from .netinfo import build_profile
from .nmaper import has_nmap, nmap_discover, nmap_service_scan, nmap_share_scan
from .plugins import builtin_plugins
from .posture import inspect_local_security, local_security_risks
from .passive.analyzer import PassiveAnalyzer
from .passive.capture import (
    DEFAULT_CAPTURE_FILTER,
    CaptureUnavailable,
    PassiveCapture,
    list_capture_interfaces,
    resolve_interface,
    scapy_available,
)
from .passive.config import PassiveConfigurationError, load_passive_settings
from .passive.correlator import correlate_assets, passive_topology_links
from .passive.dashboard import wait_with_dashboard
from .passive.models import CaptureInterface, PassiveReport
from .reporter import ReportOutputError, save_graph, save_json, save_text
from .risks import assess_network_risks, assess_port_risks, assess_share_risks, deduplicate_risks
from .scanner import COMMON_PORTS, socket_scan_many
from .topology import build_topology, neighbor_table
from .webcheck import check_web, web_risks

console = Console()
_ACTIVE_PASSIVE_CAPTURE: PassiveCapture | None = None
_ACTIVE_ARP_PROCESS: object | None = None

if TYPE_CHECKING:
    from .active_assessment.arp_models import ARPAssessmentRequest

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
        risk_table.add_column("CVE candidate(s)")
        risk_table.add_column("Evidence")
        risk_table.add_column("Recommendation")
        for risk in host.risks:
            risk_table.add_row(
                _severity_text(risk.severity),
                risk.finding,
                ", ".join(risk.cve_ids) or "none",
                risk.evidence,
                risk.recommendation,
            )
        console.print(risk_table)


def print_network_risks(report: ScanReport) -> None:
    if not report.network_risks:
        return
    table = Table(title="Network-wide topology and segmentation indicators", title_style="bold yellow", header_style="bold yellow", border_style="yellow")
    table.add_column("Severity")
    table.add_column("Finding")
    table.add_column("CVE candidate(s)")
    table.add_column("Evidence")
    table.add_column("Recommendation")
    for risk in report.network_risks:
        table.add_row(
            _severity_text(risk.severity),
            risk.finding,
            ", ".join(risk.cve_ids) or "none",
            risk.evidence,
            risk.recommendation,
        )
    console.print(table)


def print_passive_findings(passive_report: PassiveReport | None) -> None:
    if passive_report is None:
        return
    metrics = passive_report.metrics
    console.print(
        Panel.fit(
            f"[bold cyan]Passive observation complete[/bold cyan]\n"
            f"interface={passive_report.interface}  duration={passive_report.duration_seconds:.1f}s  "
            f"packets={metrics.packets_observed}  flows={metrics.flows_tracked}  findings={metrics.findings_emitted}  "
            f"queue_drops={metrics.queue_drops}",
            border_style="cyan",
        )
    )
    if not passive_report.findings:
        console.print("[green]No passive risk indicators met the selected profile thresholds.[/green]")
        return
    table = Table(
        title="Passive traffic indicators (observation, not compromise confirmation)",
        title_style="bold bright_cyan",
        header_style="bold cyan",
        border_style="blue",
    )
    table.add_column("Severity")
    table.add_column("Finding")
    table.add_column("Source → Destination")
    table.add_column("Count", justify="right")
    table.add_column("Confidence")
    for finding in passive_report.findings[:25]:
        table.add_row(
            _severity_text(finding.severity),
            finding.title,
            f"{finding.source_ip or '?'} → {finding.destination_ip or '?'}",
            str(finding.count),
            finding.confidence.upper(),
        )
    console.print(table)


def print_capture_interfaces(interfaces: List[CaptureInterface] | None = None) -> None:
    items = interfaces if interfaces is not None else list_capture_interfaces()
    table = Table(title="LANRecon passive capture interfaces", title_style="bold bright_cyan", header_style="bold cyan", border_style="cyan")
    table.add_column("Name", style="bold bright_white")
    table.add_column("Description")
    table.add_column("Up")
    table.add_column("Addresses")
    table.add_column("Capture")
    for item in items:
        capability = "yes" if item.capture_capable is True else "no" if item.capture_capable is False else "unknown (Scapy unavailable)"
        table.add_row(item.name, item.description or item.name, "yes" if item.is_up else "no", ", ".join(item.addresses) or "none", capability)
    console.print(table)
    if not scapy_available():
        console.print("[yellow]Interface inventory is available, but live capture needs the optional [bold]capture[/bold] dependency.[/yellow]")


def _select_capture_interface(args: argparse.Namespace, profile: NetworkProfile) -> CaptureInterface:
    interfaces = list_capture_interfaces()
    if not interfaces:
        raise CaptureUnavailable("No network interfaces were reported by the operating system")
    if args.interface:
        return resolve_interface(args.interface, interfaces)
    if profile.interface and profile.interface != "unknown":
        try:
            return resolve_interface(profile.interface, interfaces)
        except CaptureUnavailable:
            pass
    candidates = [
        item
        for item in interfaces
        if item.is_up and not any(address.startswith(("127.", "::1")) for address in item.addresses)
    ]
    if len(candidates) == 1:
        return candidates[0]
    if sys.stdin.isatty():
        print_capture_interfaces(interfaces)
        chosen = Prompt.ask("Capture interface", choices=[item.name for item in interfaces])
        return resolve_interface(chosen, interfaces)
    raise CaptureUnavailable("Capture interface could not be selected unambiguously; use --interface NAME after --list-interfaces")


def _wait_for_passive(capture: PassiveCapture, args: argparse.Namespace) -> None:
    elapsed = max(0.0, time.time() - capture.started_at)
    remaining = None if args.sniff_duration == 0 else max(0.0, args.sniff_duration - elapsed)

    def stop_requested() -> bool:
        return capture.reached_packet_limit.is_set() or not capture.running

    if args.live_dashboard:
        wait_with_dashboard(capture.analyzer, capture.interface, remaining, stop_requested, console)
        return
    if remaining is None:
        console.print("[cyan]Passive capture is running until Ctrl+C or the packet limit is reached.[/cyan]")
    elif remaining > 0:
        console.print(f"[cyan]Passive capture will continue for up to {remaining:.1f} more second(s). Press Ctrl+C to stop cleanly.[/cyan]")
    started = time.monotonic()
    while not stop_requested() and (remaining is None or time.monotonic() - started < remaining):
        time.sleep(0.2)


def _start_passive_capture(
    args: argparse.Namespace,
    profile: NetworkProfile,
    network: ipaddress.IPv4Network,
) -> PassiveCapture:
    selected = _select_capture_interface(args, profile)
    neighbors = neighbor_table()
    try:
        settings = load_passive_settings(
            args.config,
            profile=args.passive_profile,
            lateral_window=args.lateral_window,
            lateral_threshold=args.lateral_threshold,
            scan_threshold=args.scan_threshold,
            credential_detection=args.credential_detection,
            gateway_ip=profile.gateway,
            gateway_mac=neighbors.get(profile.gateway, ""),
        )
    except PassiveConfigurationError as exc:
        raise CaptureUnavailable(str(exc)) from exc
    local_ips = {profile.local_ip} if profile.local_ip != "unknown" else set()
    for address in selected.addresses:
        try:
            local_ips.add(str(ipaddress.ip_address(address.split("%", 1)[0])))
        except ValueError:
            continue
    analyzer = PassiveAnalyzer(
        settings=settings,
        queue_size=args.sniff_buffer_size,
        workers=args.sniff_workers,
    )
    capture = PassiveCapture(
        analyzer=analyzer,
        interface=selected.name,
        authorized_networks=[str(network)],
        local_ips=sorted(local_ips),
        capture_filter=args.sniff_filter,
        promiscuous=args.sniff_promiscuous,
        max_packets=args.sniff_max_packets,
        duration=None if args.sniff_duration == 0 else args.sniff_duration,
        save_pcap=args.save_pcap,
    )
    console.print(
        Panel.fit(
            f"[bold bright_cyan]Opt-in passive monitoring[/bold bright_cyan]\n"
            f"interface={selected.name}  filter={args.sniff_filter!r}  profile={settings.profile.value}\n"
            f"promiscuous={'enabled by explicit request' if args.sniff_promiscuous else 'disabled'}  "
            f"duration={'until interrupted' if args.sniff_duration == 0 else f'{args.sniff_duration:g}s'}\n"
            "[dim]No injection, spoofing, MITM, authentication, firewall, or routing changes are performed.[/dim]",
            border_style="bright_cyan",
        )
    )
    if args.unsafe_store_payloads:
        console.print("[bold yellow]Sensitive-data warning: the requested PCAP can contain credentials, tokens, cookies, and private content. Metadata reports remain redacted.[/bold yellow]")
    capture.start()
    return capture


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
    public_ip = parser.add_mutually_exclusive_group()
    public_ip.add_argument("--public-ip", dest="public_ip", action="store_true", help="Show the public IP (default; retained for compatibility).")
    public_ip.add_argument("--no-public-ip", dest="public_ip", action="store_false", help="Do not contact the public-IP lookup services.")
    parser.set_defaults(public_ip=True)
    arp = parser.add_argument_group("Authorized ARP Interception Assessment (active, Windows/Linux)")
    arp.add_argument(
        "--authorized-arp-assessment",
        action="store_true",
        help="Deliberately enter the separately gated, single-target external ARP assessment workflow.",
    )
    arp.add_argument("--arp-tool-provider", choices=["alandau-windows", "dsniff-linux"], help="Explicit external adapter; Linux never silently substitutes for the Windows utility.")
    arp.add_argument("--arp-tool-path", metavar="PATH", help="Absolute path to an existing alandau or dsniff arpspoof executable; never downloaded by LANRecon.")
    arp.add_argument("--arp-target", metavar="TARGET_IP", help="Exactly one authorized private IPv4 target (no CIDR, hostname, or wildcard).")
    arp.add_argument("--arp-gateway", metavar="GATEWAY_IP", help="Exact private IPv4 gateway on the selected interface subnet.")
    arp.add_argument(
        "--arp-interface",
        metavar="INTERFACE",
        help="Exact Linux interface name, Windows friendly name, or Npcap NPF identifier.",
    )
    arp.add_argument("--arp-duration", type=int, metavar="SECONDS", help="Mandatory finite assessment duration from 5 through 900 seconds.")
    arp.add_argument("--arp-authorization-reference", metavar="TEXT", help="Written-authorization ticket/reference (stored in the audit record).")
    arp.add_argument("--arp-acknowledge-disruption", action="store_true", help="Required unattended acknowledgement that connectivity may be interrupted.")
    arp.add_argument("--arp-acknowledge-sensitive-data", action="store_true", help="Required unattended acknowledgement that redirected traffic can be sensitive.")
    arp.add_argument("--arp-dry-run", action="store_true", help="Perform validation and show the plan without starting arpspoof or changing network state.")
    arp.add_argument("--arp-restore-only", action="store_true", help="Use protected recovery state to request cleanup; never starts a spoofing process.")
    parser.add_argument("--max-hosts", type=int, default=512, help="Pre-scan safety cap for subnet addresses (default: 512).")
    parser.add_argument("--output-dir", default="reports", help="Directory for JSON, text, and graph reports.")
    parser.add_argument("--list-plugins", action="store_true", help="List defensive risk plugins and exit.")
    parser.add_argument("--no-plugins", action="store_true", help="Disable built-in defensive risk plugins.")
    passive = parser.add_argument_group("opt-in passive monitoring")
    passive.add_argument("--live-sniff", action="store_true", help="Explicitly enable passive packet observation; never starts automatically.")
    passive.add_argument("--interface", help="Exact operating-system capture interface name or description.")
    passive.add_argument("--list-interfaces", action="store_true", help="List interfaces and capture availability, then exit.")
    passive.add_argument("--sniff-duration", type=float, default=60.0, metavar="SECONDS", help="Bounded capture duration (default: 60; use 0 only for an explicit until-interrupted session).")
    passive.add_argument("--sniff-filter", default=DEFAULT_CAPTURE_FILTER, metavar="BPF", help=f"Capture filter (default: {DEFAULT_CAPTURE_FILTER!r}).")
    promiscuous = passive.add_mutually_exclusive_group()
    promiscuous.add_argument("--sniff-promiscuous", dest="sniff_promiscuous", action="store_true", help="Explicitly request promiscuous capture mode.")
    promiscuous.add_argument("--no-sniff-promiscuous", dest="sniff_promiscuous", action="store_false", help="Keep promiscuous capture disabled (default).")
    parser.set_defaults(sniff_promiscuous=False)
    passive.add_argument("--sniff-buffer-size", type=int, default=4096, help="Bounded analyzer queue size (default: 4096).")
    passive.add_argument("--sniff-workers", type=int, default=2, help="Passive analyzer worker count, 1-16 (default: 2).")
    passive.add_argument("--sniff-max-packets", type=int, default=100000, help="Hard packet observation limit (default: 100000).")
    passive.add_argument("--sniff-only", action="store_true", help="Run network profiling and passive observation without active discovery or service scanning.")
    passive.add_argument("--live-dashboard", action="store_true", help="Show a non-blocking Rich passive-monitor dashboard.")
    passive.add_argument("--save-pcap", metavar="PATH", help="Explicitly save captured packets; requires --unsafe-store-payloads and may contain secrets.")
    passive.add_argument("--unsafe-store-payloads", action="store_true", help="Acknowledge sensitive raw payload storage for an explicitly requested PCAP.")
    passive.add_argument("--passive-profile", choices=["quiet", "balanced", "strict"], help="Passive detector noise profile (default: balanced or lanrecon.toml).")
    passive.add_argument("--lateral-window", type=int, metavar="SECONDS", help="Lateral-correlation window (default: 120 or lanrecon.toml).")
    passive.add_argument("--lateral-threshold", type=int, help="Unique administrative destinations needed for a horizontal heuristic (default: 5 or lanrecon.toml).")
    passive.add_argument("--scan-threshold", type=int, help="Unique peers needed for high-fan activity (default: 12 or lanrecon.toml).")
    credentials = passive.add_mutually_exclusive_group()
    credentials.add_argument("--credential-detection", dest="credential_detection", action="store_true", help="Enable redacting cleartext credential indicators.")
    credentials.add_argument("--no-credential-detection", dest="credential_detection", action="store_false", help="Disable cleartext credential indicator detection.")
    parser.set_defaults(credential_detection=None)
    passive.add_argument("--config", metavar="PATH", help="Optional lanrecon.toml containing [passive] trust and ignore lists.")
    args = parser.parse_args()
    args._parser = parser
    return args


def _arp_option_used(args: argparse.Namespace) -> bool:
    return any(
        (
            args.authorized_arp_assessment,
            args.arp_tool_provider,
            args.arp_tool_path,
            args.arp_target,
            args.arp_gateway,
            args.arp_interface,
            args.arp_duration is not None,
            args.arp_authorization_reference,
            args.arp_acknowledge_disruption,
            args.arp_acknowledge_sensitive_data,
            args.arp_dry_run,
            args.arp_restore_only,
        )
    )


def _collect_arp_request(args: argparse.Namespace, profile: NetworkProfile) -> "ARPAssessmentRequest":
    from .active_assessment.arp_models import ARPAssessmentRequest
    from .active_assessment.authorization import validate_unattended_authorization

    values = {
        "tool_provider": args.arp_tool_provider or "",
        "tool_path": args.arp_tool_path or "",
        "target_ip": args.arp_target or "",
        "gateway_ip": args.arp_gateway or "",
        "interface": args.arp_interface or "",
        "authorization_reference": args.arp_authorization_reference or "",
    }
    duration = args.arp_duration
    if sys.stdin.isatty():
        if not values["tool_provider"]:
            default_provider = "dsniff-linux" if platform.system().lower() == "linux" else "alandau-windows"
            values["tool_provider"] = Prompt.ask(
                "Explicit external ARP tool provider",
                choices=["alandau-windows", "dsniff-linux"],
                default=default_provider,
            )
        if not values["tool_path"]:
            values["tool_path"] = Prompt.ask("Absolute path to the existing provider-specific arpspoof executable")
        if not values["target_ip"]:
            values["target_ip"] = Prompt.ask("Exactly one authorized target IPv4 address")
        if not values["gateway_ip"]:
            default_gateway = profile.gateway if profile.gateway != "unknown" else None
            values["gateway_ip"] = Prompt.ask("Exact gateway IPv4 address", default=default_gateway)
        if not values["interface"]:
            default_interface = profile.interface if profile.interface != "unknown" else None
            values["interface"] = Prompt.ask("Exact operating-system interface", default=default_interface)
        if duration is None:
            raw_duration = Prompt.ask("Finite duration in seconds (5-900)")
            try:
                duration = int(raw_duration)
            except ValueError as exc:
                raise ValueError("--arp-duration must be an integer from 5 through 900") from exc
        if not values["authorization_reference"]:
            values["authorization_reference"] = Prompt.ask("Written authorization ticket/reference")
    else:
        validate_unattended_authorization(
            mode_enabled=args.authorized_arp_assessment,
            tool_provider=values["tool_provider"],
            authorization_reference=values["authorization_reference"],
            target_ip=values["target_ip"],
            gateway_ip=values["gateway_ip"],
            interface=values["interface"],
            duration_seconds=duration,
            acknowledge_disruption=args.arp_acknowledge_disruption,
            acknowledge_sensitive_data=args.arp_acknowledge_sensitive_data,
        )
    if duration is None:
        raise ValueError("--arp-duration is mandatory and must be between 5 and 900 seconds")
    return ARPAssessmentRequest(
        **values,
        duration_seconds=duration,
        acknowledge_disruption=args.arp_acknowledge_disruption,
        acknowledge_sensitive_data=args.arp_acknowledge_sensitive_data,
        dry_run=args.arp_dry_run,
        capture_enabled=args.live_sniff,
        capture_filter=args.sniff_filter,
        capture_promiscuous=args.sniff_promiscuous,
        pcap_path=args.save_pcap,
        payload_storage_enabled=bool(args.save_pcap and args.unsafe_store_payloads),
    )


def _print_arp_warning() -> None:
    from .active_assessment.authorization import AUTHORIZATION_WARNING

    console.print(Panel(AUTHORIZATION_WARNING, border_style="bold red", title="[bold white on red] ACTIVE MITM MODE [/bold white on red]"))


def _print_arp_preflight(preflight) -> None:
    table = Table(
        title="Authorized ARP Interception Assessment - validated plan",
        title_style="bold bright_red",
        border_style="red",
        header_style="bold yellow",
    )
    table.add_column("Field", style="bold bright_white")
    table.add_column("Validated value")
    safe = preflight.safe_dict()
    for key, value in safe.items():
        if key == "warnings":
            continue
        rendered = json.dumps(value, sort_keys=True) if isinstance(value, (dict, list)) else str(value)
        table.add_row(key, rendered)
    console.print(table)
    for warning in safe["warnings"]:
        console.print(f"[bold yellow]WARNING:[/bold yellow] {warning}")


def _confirm_arp_authorization(args: argparse.Namespace, request: "ARPAssessmentRequest") -> None:
    from .active_assessment.authorization import (
        EXACT_AUTHORIZATION_PHRASE,
        interactive_authorization,
        validate_unattended_authorization,
    )

    _print_arp_warning()
    if sys.stdin.isatty():
        confirmed = interactive_authorization(
            lambda acknowledgement: Confirm.ask(f"[ ] {acknowledgement}", default=False),
            lambda prompt: Prompt.ask(prompt),
        )
        if not confirmed:
            raise ValueError(
                f"authorization was not confirmed; every acknowledgement and the exact phrase "
                f"{EXACT_AUTHORIZATION_PHRASE!r} are required"
            )
        return
    validate_unattended_authorization(
        mode_enabled=args.authorized_arp_assessment,
        tool_provider=request.tool_provider,
        authorization_reference=request.authorization_reference,
        target_ip=request.target_ip,
        gateway_ip=request.gateway_ip,
        interface=request.interface,
        duration_seconds=request.duration_seconds,
        acknowledge_disruption=request.acknowledge_disruption,
        acknowledge_sensitive_data=request.acknowledge_sensitive_data,
    )


def _arp_interface_is_up(name: str) -> bool:
    stats = psutil.net_if_stats().get(name)
    return bool(stats and stats.isup)


def _stop_passive_capture(capture: PassiveCapture | None) -> PassiveReport | None:
    global _ACTIVE_PASSIVE_CAPTURE
    if capture is None:
        return None
    try:
        return capture.stop()
    except (CaptureUnavailable, TimeoutError):
        capture.abort()
        return None
    finally:
        _ACTIVE_PASSIVE_CAPTURE = None


def _run_arp_restore_only(args: argparse.Namespace, profile: NetworkProfile) -> None:
    from .active_assessment.arp_models import ARPAssessmentAudit, AssessmentState, RestorationResult
    from .active_assessment.arp_restoration import (
        load_recovery_state,
        recovery_state_path,
        restore_only,
        save_audit_record,
        utc_now,
    )

    print_profile(profile)
    path = recovery_state_path(args.output_dir)
    console.print(
        Panel.fit(
            f"[bold yellow]ARP restoration-only recovery[/bold yellow]\nstate={path}\n"
            "This operation will never start arpspoof or send a new assessment command.",
            border_style="yellow",
        )
    )
    try:
        state = load_recovery_state(path)
        result = restore_only(path)
    except ValueError as exc:
        state = {}
        result = RestorationResult("failed", f"{exc}. No spoofing process was started.")
    style = "yellow" if result.status == "attempted" else "bold red"
    console.print(f"[{style}]Restoration {result.status}:[/{style}] {result.detail}")
    audit = ARPAssessmentAudit(
        authorization_confirmed=False,
        authorization_reference="recovery-state-only",
        interface=str(state.get("interface", "")),
        target_ip=str(state.get("target_ip", "")),
        gateway_ip=str(state.get("gateway_ip", "")),
        requested_duration_seconds=int(state.get("intended_duration_seconds", 0)),
        started_at=str(state.get("started_at", "")),
        ended_at=utc_now(),
        termination_reason="restore_only",
        restoration_status=result.status,
        platform=str(state.get("platform", "")),
        tool_provider=str(state.get("tool_provider", "")),
        tool_path=str(state.get("tool_path", "")),
        tool_sha256=str(state.get("tool_sha256", "")),
        pcap_saved=False,
        payload_storage_enabled=False,
        state_history=[
            AssessmentState.DISABLED.value,
            AssessmentState.RESTORING.value,
            AssessmentState.COMPLETED.value if result.status != "failed" else AssessmentState.RESTORATION_FAILED.value,
        ],
        warnings=[result.detail],
    )
    audit_path = save_audit_record(audit, args.output_dir)
    console.print(f"[green]Saved recovery audit:[/green] {audit_path}")


def _run_authorized_arp_assessment(
    args: argparse.Namespace,
    profile: NetworkProfile,
    parser: argparse.ArgumentParser,
) -> None:
    import signal
    import threading

    from .active_assessment.arp_adapter import build_arpspoof_argv
    from .active_assessment.arp_models import (
        ARPAssessmentAudit,
        AssessmentLifecycle,
        AssessmentState,
        ProcessResult,
    )
    from .active_assessment.arp_preflight import ARPPreflightError, run_preflight
    from .active_assessment.arp_restoration import (
        evaluate_restoration,
        recovery_state_path,
        save_audit_record,
        utc_now,
        write_recovery_state,
    )
    from .active_assessment.process_manager import ARPProcessManager, DuplicateAssessmentError

    global _ACTIVE_ARP_PROCESS, _ACTIVE_PASSIVE_CAPTURE
    incompatible = any(
        (
            args.auto,
            args.cidr,
            args.inspect,
            args.scope,
            args.use_nmap,
            args.no_nmap,
            args.os_detect,
            args.trace_routes,
            args.share_enum,
            args.web_check,
            args.graph,
            args.top_ports,
            args.ports,
            args.sniff_only,
        )
    )
    if incompatible:
        parser.error(
            "--authorized-arp-assessment is a separate workflow and cannot be combined with normal discovery, Nmap, inspection, graph, or sniff-only commands"
        )
    if any(
        (
            getattr(args, "interface", None),
            getattr(args, "live_dashboard", False),
            getattr(args, "passive_profile", None),
            getattr(args, "config", None),
            getattr(args, "credential_detection", None) is not None,
            getattr(args, "lateral_window", None) is not None,
            getattr(args, "lateral_threshold", None) is not None,
            getattr(args, "scan_threshold", None) is not None,
        )
    ):
        parser.error(
            "the ARP workflow fixes capture to --arp-interface with the strict privacy profile; separate interface, dashboard, profile, config, credential, and threshold overrides are not accepted"
        )
    if args.save_pcap and not (args.live_sniff and args.unsafe_store_payloads):
        parser.error("an ARP-assessment PCAP requires --live-sniff and --unsafe-store-payloads")
    lifecycle = AssessmentLifecycle()
    lifecycle.transition(AssessmentState.PREFLIGHT)
    try:
        request = _collect_arp_request(args, profile)
        preflight = run_preflight(request)
    except (ValueError, ARPPreflightError) as exc:
        lifecycle.transition(AssessmentState.FAILED)
        if isinstance(exc, ARPPreflightError):
            _print_arp_warning()
            for error in exc.errors:
                console.print(f"[bold red]PREFLIGHT FAILED:[/bold red] {error}")
        parser.error(str(exc))
        return
    _print_arp_preflight(preflight)
    lifecycle.transition(AssessmentState.AWAITING_AUTHORIZATION)
    try:
        _confirm_arp_authorization(args, request)
    except ValueError as exc:
        lifecycle.transition(AssessmentState.FAILED)
        parser.error(str(exc))
        return
    lifecycle.transition(AssessmentState.READY)
    audit = ARPAssessmentAudit(
        authorization_confirmed=True,
        authorization_reference=request.authorization_reference,
        interface=preflight.interface.name,
        target_ip=request.target_ip,
        gateway_ip=request.gateway_ip,
        requested_duration_seconds=request.duration_seconds,
        platform=preflight.platform_name,
        tool_provider=request.tool_provider,
        tool_path=request.tool_path,
        tool_sha256=preflight.tool_sha256,
        pcap_saved=False,
        payload_storage_enabled=request.payload_storage_enabled,
        warnings=list(preflight.warnings),
    )
    if request.dry_run:
        lifecycle.transition(AssessmentState.COMPLETED)
        audit.ended_at = utc_now()
        audit.termination_reason = "dry_run_completed_no_process_started"
        audit.restoration_status = "not_required"
        audit.state_history = list(lifecycle.history)
        audit_path = save_audit_record(audit, args.output_dir)
        console.print("[bold green]DRY RUN COMPLETE:[/bold green] no child process started and no network/system settings changed.")
        console.print(f"[green]Saved dry-run audit:[/green] {audit_path}")
        return

    manager: ARPProcessManager | None = None
    passive_capture: PassiveCapture | None = None
    passive_report: PassiveReport | None = None
    process_result: ProcessResult | None = None
    restoration = None
    recovery_path = recovery_state_path(args.output_dir)
    shutdown_requested = threading.Event()
    saved_signal_handlers: dict[int, object] = {}
    try:
        if args.live_sniff:
            args.interface = preflight.interface.name
            args.passive_profile = "strict"
            args.credential_detection = True
            args.sniff_duration = float(request.duration_seconds + 15)
            network = ipaddress.IPv4Network(preflight.local_network)
            capture_profile = NetworkProfile(**profile.__dict__)
            capture_profile.interface = preflight.interface.name
            capture_profile.local_ip = preflight.interface.ipv4_address
            capture_profile.netmask = preflight.interface.netmask
            capture_profile.cidr = preflight.local_network
            capture_profile.gateway = request.gateway_ip
            capture_profile.mac_address = preflight.interface.mac_address
            passive_capture = _start_passive_capture(args, capture_profile, network)
            passive_capture.analyzer.authorized_arp.register(
                local_mac=preflight.interface.mac_address,
                target_ip=request.target_ip,
                target_mac=preflight.target_mac,
                gateway_ip=request.gateway_ip,
                gateway_mac=preflight.gateway_mac,
                authorization_reference=request.authorization_reference,
                duration=request.duration_seconds,
            )
            _ACTIVE_PASSIVE_CAPTURE = passive_capture

        manager = ARPProcessManager(
            Path(args.output_dir) / ".lanrecon_arp_assessment.lock",
            platform_name=preflight.platform_name,
        )
        _ACTIVE_ARP_PROCESS = manager
        # Persist original mappings before launch; PID 0 denotes the pre-launch record.
        write_recovery_state(recovery_path, preflight, 0)
        pid = manager.start(build_arpspoof_argv(preflight))
        audit.started_at = utc_now()
        lifecycle.transition(AssessmentState.RUNNING)
        write_recovery_state(recovery_path, preflight, pid)
        for signal_name in ("SIGTERM", "SIGBREAK"):
            signal_value = getattr(signal, signal_name, None)
            if signal_value is not None:
                try:
                    saved_signal_handlers[signal_value] = signal.getsignal(signal_value)
                    signal.signal(signal_value, lambda _signum, _frame: shutdown_requested.set())
                except (OSError, ValueError):
                    continue
        console.print(
            Panel.fit(
                f"[bold red]AUTHORIZED ACTIVE ARP ASSESSMENT RUNNING[/bold red]\n"
                f"platform={preflight.platform_name}  provider={request.tool_provider}\n"
                f"target={request.target_ip}  gateway={request.gateway_ip}  interface={preflight.interface.name}\n"
                f"hard timeout={request.duration_seconds}s  PID={pid}\n"
                "Press Ctrl+C for supervised cleanup.",
                border_style="bold red",
            )
        )

        def before_stop() -> None:
            if lifecycle.state == AssessmentState.RUNNING:
                lifecycle.transition(AssessmentState.STOPPING)
            if passive_capture is not None:
                passive_capture.analyzer.authorized_arp.mark_restoring()

        process_result = manager.wait(
            request.duration_seconds,
            stop_requested=(
                lambda: shutdown_requested.is_set()
                or (passive_capture is not None and not passive_capture.running)
            ),
            interface_available=lambda: _arp_interface_is_up(preflight.interface.name),
            heartbeat=lambda remaining: console.print(f"[red]ARP assessment: {remaining:>3}s remaining[/red]", end="\r"),
            before_stop=before_stop,
        )
        if process_result.termination_reason == "emergency_stop":
            if shutdown_requested.is_set():
                process_result.termination_reason = "parent_termination_signal"
            elif passive_capture is not None and not passive_capture.running:
                process_result.termination_reason = "capture_subsystem_failure"
        console.print()
        if lifecycle.state == AssessmentState.RUNNING:
            lifecycle.transition(AssessmentState.STOPPING)
        lifecycle.transition(AssessmentState.RESTORING)
        restoration = evaluate_restoration(preflight, process_result)
        if restoration.status == "failed":
            lifecycle.transition(AssessmentState.RESTORATION_FAILED)
        else:
            lifecycle.transition(AssessmentState.COMPLETED)
    except (CaptureUnavailable, DuplicateAssessmentError, OSError, RuntimeError) as exc:
        if manager is not None and manager.pid is not None:
            if lifecycle.state == AssessmentState.RUNNING:
                lifecycle.transition(AssessmentState.STOPPING)
            manager.stop()
            if lifecycle.state in {AssessmentState.STOPPING, AssessmentState.FAILED}:
                lifecycle.transition(AssessmentState.RESTORING)
            process_result = ProcessResult(
                termination_reason="assessment_error",
                return_code=manager.process.poll() if manager.process is not None else None,
                stdout=manager.stdout_buffer.value(),
                stderr=manager.stderr_buffer.value(),
                graceful_stop_requested=manager.graceful_stop_requested,
                forced_termination=manager.forced_termination,
            )
            restoration = evaluate_restoration(preflight, process_result)
            lifecycle.transition(
                AssessmentState.RESTORATION_FAILED if restoration.status == "failed" else AssessmentState.COMPLETED
            )
        elif lifecycle.state == AssessmentState.READY:
            lifecycle.transition(AssessmentState.FAILED)
        audit.termination_reason = f"assessment_error:{type(exc).__name__}"
        audit.warnings.append(str(exc))
        console.print(f"[bold red]Assessment stopped:[/bold red] {exc}")
    finally:
        for signal_value, previous_handler in saved_signal_handlers.items():
            try:
                signal.signal(signal_value, previous_handler)
            except (OSError, ValueError):
                pass
        _ACTIVE_ARP_PROCESS = None
        passive_report = _stop_passive_capture(passive_capture)
        audit.ended_at = utc_now()
        if process_result is not None:
            audit.termination_reason = process_result.termination_reason
        if restoration is not None:
            audit.restoration_status = restoration.status
            audit.warnings.append(restoration.detail)
            style = "yellow" if restoration.status == "attempted" else "bold red"
            console.print(f"[{style}]Restoration {restoration.status}:[/{style}] {restoration.detail}")
        audit.pcap_saved = bool(args.save_pcap and Path(args.save_pcap).is_file())
        audit.state_history = list(lifecycle.history)
        try:
            audit_path = save_audit_record(audit, args.output_dir)
            console.print(f"[green]Saved authorized-assessment audit:[/green] {audit_path}")
        except OSError as exc:
            console.print(f"[bold red]Audit report could not be saved:[/bold red] {exc}")
        if passive_report is not None:
            print_passive_findings(passive_report)
        if restoration is not None and restoration.status != "confirmed":
            console.print(f"[bold yellow]Recovery state retained for review:[/bold yellow] {recovery_path}")


def _main() -> None:
    global _ACTIVE_PASSIVE_CAPTURE
    args = _parse_args()
    parser = args._parser
    plugins = builtin_plugins()
    if args.list_interfaces:
        print_capture_interfaces()
        return
    if args.list_plugins:
        table = Table(title="LANRecon Pro Plugins")
        table.add_column("Plugin")
        table.add_column("Purpose")
        for name, plugin in plugins.items():
            table.add_row(name, (plugin.__doc__ or "Defensive risk checks").strip().splitlines()[0])
        console.print(table)
        return

    if _arp_option_used(args):
        if args.arp_restore_only:
            restore_conflicts = any(
                (
                    args.authorized_arp_assessment,
                    args.arp_dry_run,
                    args.arp_tool_provider,
                    args.arp_tool_path,
                    args.arp_target,
                    args.arp_gateway,
                    args.arp_interface,
                    args.arp_duration is not None,
                    args.arp_authorization_reference,
                    args.arp_acknowledge_disruption,
                    args.arp_acknowledge_sensitive_data,
                    args.auto,
                    args.cidr,
                    args.inspect,
                    args.scope,
                    args.live_sniff,
                    args.sniff_only,
                    args.use_nmap,
                    args.no_nmap,
                    args.os_detect,
                    args.trace_routes,
                    args.share_enum,
                    args.web_check,
                    args.graph,
                    args.top_ports,
                    args.ports,
                )
            )
            if restore_conflicts:
                parser.error("--arp-restore-only is a standalone recovery workflow and cannot be combined with scan, sniff, or active-assessment options")
            profile = build_profile(include_public_ip=args.public_ip)
            _run_arp_restore_only(args, profile)
            return
        if not args.authorized_arp_assessment:
            parser.error("ARP assessment options require --authorized-arp-assessment; ordinary LANRecon commands never activate interception")
        profile = build_profile(include_public_ip=args.public_ip)
        console.print(Panel.fit(
            f"[bold bright_cyan]LANRecon Pro {__version__}[/bold bright_cyan]\n"
            "[bold red]Separately gated Authorized ARP Interception Assessment[/bold red]",
            border_style="red",
        ))
        print_profile(profile)
        _run_authorized_arp_assessment(args, profile, parser)
        return

    if args.sniff_only:
        args.live_sniff = True
    if not any((args.auto, args.cidr, args.inspect, args.sniff_only)):
        parser.error("use --auto, --cidr, --inspect PRIVATE_IP, --sniff-only, or --list-interfaces")
    if args.scope and not args.auto:
        parser.error("--scope is only valid with --auto")
    if args.max_hosts < 1:
        parser.error("--max-hosts must be positive")
    if args.sniff_duration < 0:
        parser.error("--sniff-duration must be zero or positive")
    if not 64 <= args.sniff_buffer_size <= 1_000_000:
        parser.error("--sniff-buffer-size must be between 64 and 1000000")
    if not 1 <= args.sniff_workers <= 16:
        parser.error("--sniff-workers must be between 1 and 16")
    if not 1 <= args.sniff_max_packets <= 2_000_000:
        parser.error("--sniff-max-packets must be between 1 and 2000000")
    if args.save_pcap and not args.unsafe_store_payloads:
        parser.error("--save-pcap requires --unsafe-store-payloads because a PCAP can retain sensitive raw payloads")
    passive_only_options = any(
        (
            args.interface,
            args.live_dashboard,
            args.save_pcap,
            args.unsafe_store_payloads,
            args.sniff_promiscuous,
            args.passive_profile,
            args.config,
            args.credential_detection is not None,
            args.lateral_window is not None,
            args.lateral_threshold is not None,
            args.scan_threshold is not None,
            args.sniff_duration != 60.0,
            args.sniff_filter != DEFAULT_CAPTURE_FILTER,
            args.sniff_buffer_size != 4096,
            args.sniff_workers != 2,
            args.sniff_max_packets != 100000,
        )
    )
    if passive_only_options and not args.live_sniff:
        parser.error("passive capture options require --live-sniff (or --sniff-only)")
    if not 0 <= args.top_ports <= 65535:
        parser.error("--top-ports must be between 0 and 65535")
    if args.no_nmap and any((args.os_detect, args.trace_routes, args.share_enum)):
        parser.error("--os-detect, --trace-routes, and --share-enum require Nmap consent and cannot be combined with --no-nmap")
    if args.sniff_only and any((args.use_nmap, args.os_detect, args.trace_routes, args.share_enum, args.web_check, args.top_ports, args.ports)):
        parser.error("--sniff-only cannot be combined with active Nmap, service, web, port, route, or share options")
    try:
        ports = parse_ports(args.ports) if args.ports else COMMON_PORTS
    except ValueError as exc:
        parser.error(str(exc))

    profile = build_profile(args.cidr, include_public_ip=args.public_ip)
    try:
        if args.sniff_only and not any((args.auto, args.inspect)):
            scope, target = "subnet", args.cidr or profile.cidr
        else:
            scope, target = _choose_scope(args, profile)
    except ValueError as exc:
        parser.error(str(exc))
    if target == "unknown":
        parser.error("could not determine subnet; use --cidr manually")

    try:
        if scope == "subnet":
            network = ipaddress.IPv4Network(target, strict=False)
            usable = network.num_addresses - (2 if network.prefixlen <= 30 else 0)
            if not args.sniff_only and usable > args.max_hosts:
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
    nmap_enabled = False if args.sniff_only else _nmap_consent(args, scope, target)
    passive_capture: PassiveCapture | None = None
    passive_report: PassiveReport | None = None
    if args.live_sniff:
        try:
            passive_capture = _start_passive_capture(args, profile, network)
            _ACTIVE_PASSIVE_CAPTURE = passive_capture
        except CaptureUnavailable as exc:
            if args.sniff_only:
                parser.error(str(exc))
            console.print(f"[bold yellow]Passive monitoring could not start:[/bold yellow] {exc}")
            console.print("[dim]The explicitly requested active assessment can continue; no capture or system settings were changed.[/dim]")

    if args.sniff_only:
        if passive_capture is None:
            parser.error("--sniff-only requires a working passive capture interface")
        try:
            _wait_for_passive(passive_capture, args)
        except KeyboardInterrupt:
            console.print("\n[yellow]Stopping passive observation at operator request...[/yellow]")
        try:
            passive_report = passive_capture.stop()
        except (CaptureUnavailable, TimeoutError) as exc:
            parser.error(f"passive capture could not stop cleanly: {exc}")
        _ACTIVE_PASSIVE_CAPTURE = None
        dns_records = enumerate_local_dns([], profile)
        topology_links = build_topology(profile, [], neighbor_table())
        topology_links.extend(passive_topology_links(passive_report))
        report = ScanReport(
            profile=profile,
            hosts=[],
            summary={
                "hosts_discovered": 0,
                "passive_packets_observed": passive_report.metrics.packets_observed,
                "passive_flows": passive_report.metrics.flows_tracked,
                "passive_findings": passive_report.metrics.findings_emitted,
                "topology_links": len(topology_links),
                "dns_records": len(dns_records),
            },
            dns_records=dns_records,
            topology_links=topology_links,
            local_security=inspect_local_security(),
            scan_options={
                "scope": "passive-only",
                "target": str(network),
                "nmap_authorized": False,
                "active_discovery_performed": False,
                "active_service_scanning_performed": False,
            },
            passive_monitoring=passive_report.to_dict(),
        )
        print_passive_findings(passive_report)
        json_path = save_json(report, args.output_dir)
        text_path = save_text(report, args.output_dir)
        console.print(f"[green]Saved JSON report:[/green] {json_path}")
        console.print(f"[green]Saved text report:[/green] {text_path}")
        if args.graph:
            graph_path = save_graph(report, args.output_dir)
            console.print(f"[green]Saved passive topology graph:[/green] {graph_path}")
        return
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
    if passive_capture is not None:
        passive_capture.analyzer.update_asset_roles({host.ip: set(host.roles) for host in hosts})
        probe_duration = max(30.0, min(300.0, args.sniff_duration or 300.0))
        for destination in targets:
            if nmap_enabled and args.top_ports:
                passive_capture.analyzer.expected_probes.register(
                    source_ip=profile.local_ip,
                    destination_ip=destination,
                    transport="TCP",
                    destination_port=None,
                    duration=probe_duration,
                    module="nmap-top-ports-scan",
                )
            for port in ports:
                passive_capture.analyzer.expected_probes.register(
                    source_ip=profile.local_ip,
                    destination_ip=destination,
                    transport="TCP",
                    destination_port=port,
                    duration=probe_duration,
                    module="nmap-service-scan" if nmap_enabled else "socket-service-scan",
                )
            if args.share_enum and nmap_enabled:
                for port in (111, 139, 445):
                    passive_capture.analyzer.expected_probes.register(
                        source_ip=profile.local_ip,
                        destination_ip=destination,
                        transport="TCP",
                        destination_port=port,
                        duration=probe_duration,
                        module="nmap-share-enumeration",
                    )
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
        host.service_details = dict(sorted((service.get("service_details") or {}).items()))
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
        host.risks.extend(assess_cve_candidates(host))
        if args.web_check:
            host.web_findings = check_web(host.ip, host.open_ports)
            host.risks.extend(web_risks(host.web_findings))
        if not args.no_plugins:
            for plugin in plugins.values():
                host.risks.extend(plugin(host, profile))
        if host.ip == profile.local_ip:
            host.risks.extend(local_security_risks(host.ip, local_posture))
        host.risks = deduplicate_risks(host.risks)

    if passive_capture is not None:
        passive_capture.analyzer.update_asset_roles({host.ip: set(host.roles) for host in hosts})
        try:
            _wait_for_passive(passive_capture, args)
        except KeyboardInterrupt:
            console.print("\n[yellow]Stopping passive observation at operator request...[/yellow]")
        try:
            passive_report = passive_capture.stop()
        except (CaptureUnavailable, TimeoutError) as exc:
            console.print(f"[yellow]Passive capture ended with a recoverable error: {exc}[/yellow]")
            passive_capture.abort()
        _ACTIVE_PASSIVE_CAPTURE = None
        if passive_report is not None:
            correlate_assets(hosts, passive_report)

    dns_records = enumerate_local_dns(hosts, profile)
    topology_links = build_topology(profile, hosts, neighbor_table())
    if passive_report is not None:
        topology_links.extend(passive_topology_links(passive_report))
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
        "cve_candidates": sum(len(risk.cve_ids) for host in hosts for risk in host.risks),
        "arp_mac_addresses": len(arp_entries),
        "shares_discovered": sum(len(host.shares) for host in hosts),
        "os_fingerprints": sum(host.os_family != "unknown" for host in hosts),
        "observed_route_hops": sum(len(host.route_hops) for host in hosts),
        "passive_packets_observed": passive_report.metrics.packets_observed if passive_report else 0,
        "passive_flows": passive_report.metrics.flows_tracked if passive_report else 0,
        "passive_findings": passive_report.metrics.findings_emitted if passive_report else 0,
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
            "cve_correlation": "offline curated banner/version candidates; no vulnerability exploitation",
            "passive_monitoring_enabled": passive_report is not None,
            "passive_promiscuous": passive_report.promiscuous if passive_report else False,
        },
        passive_monitoring=passive_report.to_dict() if passive_report else None,
    )

    print_hosts(hosts)
    print_network_risks(report)
    print_passive_findings(passive_report)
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


def main() -> None:
    global _ACTIVE_ARP_PROCESS, _ACTIVE_PASSIVE_CAPTURE
    try:
        _main()
    except KeyboardInterrupt:
        console.print("\n[yellow]LANRecon stopped at operator request.[/yellow]")
    except ReportOutputError as exc:
        console.print(f"\n[bold red]Report output failed:[/bold red] {exc}")
        raise SystemExit(2) from None
    finally:
        if _ACTIVE_ARP_PROCESS is not None:
            try:
                _ACTIVE_ARP_PROCESS.stop()  # type: ignore[attr-defined]
            finally:
                _ACTIVE_ARP_PROCESS = None
        if _ACTIVE_PASSIVE_CAPTURE is not None:
            _ACTIVE_PASSIVE_CAPTURE.abort()
            _ACTIVE_PASSIVE_CAPTURE = None


if __name__ == "__main__":
    main()
