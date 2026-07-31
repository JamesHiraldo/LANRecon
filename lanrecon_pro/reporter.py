import json
from html import escape
from datetime import datetime
from pathlib import Path

from .models import ScanReport


class ReportOutputError(RuntimeError):
    """Raised when a report destination cannot be created or written."""


def _output_error(path: Path, exc: OSError | ValueError) -> ReportOutputError:
    try:
        destination = path.resolve(strict=False)
    except (OSError, RuntimeError):
        destination = path.absolute()
    return ReportOutputError(
        f"Could not write LANRecon reports to '{destination}': {exc}. "
        "Choose a writable directory with --output-dir PATH."
    )


def ensure_reports_dir(output_dir: str = "reports") -> Path:
    path = Path(output_dir).expanduser()
    try:
        path.mkdir(parents=True, exist_ok=True)
        if not path.is_dir():
            raise NotADirectoryError(f"the report destination is not a directory: {path}")
    except (OSError, ValueError) as exc:
        raise _output_error(path, exc) from exc
    return path


def _write_text(path: Path, content: str) -> None:
    try:
        path.write_text(content, encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise _output_error(path.parent, exc) from exc


def save_json(report: ScanReport, output_dir: str = "reports") -> str:
    d = ensure_reports_dir(output_dir)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = d / f"lanrecon_report_{ts}.json"
    _write_text(path, json.dumps(report.to_dict(), indent=2))
    return str(path)


def save_text(report: ScanReport, output_dir: str = "reports") -> str:
    d = ensure_reports_dir(output_dir)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = d / f"lanrecon_report_{ts}.txt"
    lines = []
    p = report.profile
    lines.append("LANRecon Pro Report")
    lines.append("=" * 60)
    if report.scan_options:
        lines.append("Scan methodology:")
        for key, value in report.scan_options.items():
            lines.append(f"  {key}: {value}")
    lines.append(f"Interface: {p.interface}")
    lines.append(f"Local IP: {p.local_ip}")
    lines.append(f"CIDR: {p.cidr}")
    lines.append(f"Gateway: {p.gateway}")
    lines.append(f"DNS: {', '.join(p.dns_servers) if p.dns_servers else 'unknown'}")
    lines.append(f"DNS search domains: {', '.join(p.dns_search_domains) if p.dns_search_domains else 'none observed'}")
    lines.append(f"Public IP: {p.public_ip}")
    if p.routes:
        lines.append("Configured IPv4 routes:")
        for route in p.routes:
            lines.append(f"  {route['destination']} via {route['gateway']} interface={route['interface']} metric={route['metric']}")
    lines.append(f"Local firewall: {report.local_security.firewall_product} | {report.local_security.firewall_state}")
    if report.local_security.firewall_rule_summary:
        lines.append("Local firewall rule summary: " + ", ".join(f"{key}={value}" for key, value in report.local_security.firewall_rule_summary.items()))
    if report.local_security.listening_tcp_ports:
        lines.append("Local listening TCP ports: " + ", ".join(map(str, report.local_security.listening_tcp_ports)))
    if report.passive_monitoring:
        passive = report.passive_monitoring
        metrics = passive.get("metrics", {})
        lines.append("")
        lines.append("Passive monitoring (observed traffic; not compromise confirmation)")
        lines.append(f"  Enabled: {passive.get('enabled', False)}")
        lines.append(f"  Interface: {passive.get('interface', 'unknown')}")
        lines.append(f"  Time: {passive.get('started_at', 'unknown')} to {passive.get('ended_at', 'unknown')}")
        lines.append(f"  Duration: {passive.get('duration_seconds', 0)} seconds")
        lines.append(f"  Promiscuous: {passive.get('promiscuous', False)}")
        lines.append(f"  Filter: {passive.get('capture_filter', '')}")
        lines.append(f"  Profile: {passive.get('profile', 'balanced')}")
        if passive.get("settings"):
            lines.append("  Detector settings: " + ", ".join(f"{key}={value}" for key, value in passive.get("settings", {}).items()))
        lines.append(
            "  Metrics: "
            f"observed={metrics.get('packets_observed', 0)}, accepted={metrics.get('packets_accepted', 0)}, "
            f"ignored={metrics.get('packets_ignored', 0)}, drops={metrics.get('queue_drops', 0)}, "
            f"parser_errors={metrics.get('parser_errors', 0)}, detector_errors={metrics.get('detector_errors', 0)}, "
            f"flows={metrics.get('flows_tracked', 0)}, findings={metrics.get('findings_emitted', 0)}"
        )
        for warning in passive.get("warnings", []):
            lines.append(f"  Warning: {warning}")
        for limitation in passive.get("limitations", []):
            lines.append(f"  Limitation: {limitation}")
        findings = passive.get("findings", [])
        if findings:
            lines.append("  Deduplicated passive findings:")
            for finding in findings:
                lines.append(
                    f"    [{str(finding.get('severity', 'info')).upper()}] {finding.get('title', 'Passive indicator')} "
                    f"count={finding.get('count', 1)} confidence={str(finding.get('confidence', 'unknown')).upper()}"
                )
                lines.append(
                    f"      Flow: {finding.get('source_ip', 'unknown')}:{finding.get('source_port', '')} -> "
                    f"{finding.get('destination_ip', 'unknown')}:{finding.get('destination_port', '')} "
                    f"{finding.get('transport', '')}/{finding.get('application_protocol', '')}"
                )
                lines.append(
                    f"      Seen: first={finding.get('first_seen', 'unknown')} last={finding.get('last_seen', 'unknown')} "
                    f"source_type={finding.get('source_type', 'passive')} evidence_type={finding.get('evidence_type', 'observed_network_traffic')}"
                )
                for evidence in finding.get("evidence", []):
                    lines.append(f"      Evidence: {evidence}")
                lines.append(f"      Why: {finding.get('explanation', '')}")
                if finding.get("severity_reasons"):
                    lines.append(f"      Severity reasons: {'; '.join(finding.get('severity_reasons', []))}")
                if finding.get("may_be_benign"):
                    lines.append(f"      May be benign: {finding.get('may_be_benign')}")
                lines.append(f"      Fix: {finding.get('remediation', '')}")
    lines.append("")
    lines.append("ARP / MAC inventory (local broadcast domain only)")
    if report.arp_entries:
        for entry in report.arp_entries:
            lines.append(f"  {entry.ip} {entry.mac_address} vendor={entry.vendor} source={entry.source}")
    else:
        lines.append("  No link-layer neighbors observed in this scan scope.")
    lines.append("")
    lines.append("Observed and inferred topology links")
    for link in report.topology_links:
        lines.append(f"  {link.source} -> {link.target}: {link.relationship} [{link.confidence} confidence]")
        lines.append(f"    Evidence: {link.evidence}")
    if report.network_risks:
        lines.append("")
        lines.append("Network-wide topology and segmentation indicators")
        for risk in report.network_risks:
            lines.append(f"  [{risk.severity.upper()}] {risk.finding}")
            if risk.cve_ids:
                lines.append(f"    CVE candidates: {', '.join(risk.cve_ids)}")
            lines.append(f"    Evidence: {risk.evidence}")
            lines.append(f"    Confidence: {risk.confidence}")
            lines.append(f"    Fix: {risk.recommendation}")
            for reference in risk.references:
                lines.append(f"    Reference: {reference}")
    lines.append("")
    lines.append("Local DNS inventory")
    for record in report.dns_records:
        lines.append(f"  {record.name} {record.record_type} {record.value} ({record.source})")
    lines.append("")
    for h in report.hosts:
        roles = ", ".join(h.roles) if h.roles else "asset"
        lines.append(f"Host: {h.ip} | {h.hostname} | {h.device_type} | {h.mac_address} | {h.vendor} | {roles}")
        if h.os_guess != "unknown":
            lines.append(f"  OS/service fingerprint: {h.os_guess}")
        lines.append(f"  Platform category: {h.os_family} | confidence={h.os_confidence} | source={h.fingerprint_source}")
        if h.dns_names:
            lines.append("  DNS names: " + ", ".join(h.dns_names))
        if h.open_ports:
            lines.append("  Open ports: " + ", ".join(f"{port}/{svc}" for port, svc in h.open_ports.items()))
        if h.web_findings:
            lines.append("  Web findings:")
            for wf in h.web_findings:
                lines.append(f"    [{wf.status_code}] {wf.url} {wf.title}")
        if h.route_hops:
            lines.append("  Observed route hops:")
            for hop in h.route_hops:
                lines.append(f"    TTL {hop.ttl}: {hop.ip} {hop.hostname} RTT={hop.rtt_ms}ms")
        if h.shares:
            lines.append("  Discovered shares/exports (anonymous or guest enumeration; no credentials supplied):")
            for share in h.shares:
                lines.append(
                    f"    {share.protocol} {share.name} type={share.share_type} "
                    f"anonymous={share.anonymous_access} clients={share.allowed_clients}"
                )
        if h.risks:
            lines.append("  Risks:")
            for r in h.risks:
                lines.append(f"    [{r.severity.upper()}] {r.category}: {r.finding}")
                if r.cve_ids:
                    lines.append(f"      CVE candidates: {', '.join(r.cve_ids)}")
                lines.append(f"      Evidence: {r.evidence}")
                lines.append(f"      Confidence: {r.confidence}")
                lines.append(f"      Fix: {r.recommendation}")
                for reference in r.references:
                    lines.append(f"      Reference: {reference}")
        lines.append("")
    _write_text(path, "\n".join(lines))
    return str(path)


def save_graph(report: ScanReport, output_dir: str = "reports") -> str:
    import networkx as nx
    from pyvis.network import Network

    d = ensure_reports_dir(output_dir)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = d / f"lanrecon_graph_{ts}.html"
    g = nx.Graph()
    severity_color = {"critical": "#7f1d1d", "high": "#dc2626", "medium": "#f59e0b", "low": "#3b82f6", "info": "#64748b"}
    passive_findings = (report.passive_monitoring or {}).get("findings", [])
    passive_by_ip = {}
    for finding in passive_findings:
        for address in (finding.get("source_ip", ""), finding.get("destination_ip", "")):
            if address:
                passive_by_ip.setdefault(address, []).append(finding)
    for h in report.hosts:
        material = [r for r in h.risks if r.severity in {"medium", "high", "critical"}]
        host_passive = passive_by_ip.get(h.ip, [])
        worst = next(
            (
                level
                for level in ("critical", "high", "medium")
                if any(r.severity == level for r in material) or any(item.get("severity") == level for item in host_passive)
            ),
            "info",
        )
        risk_lines = "".join(f"<br>[{escape(r.severity.upper())}] {escape(r.finding)}" for r in h.risks[:8])
        passive_lines = "".join(
            f"<br>[PASSIVE {escape(str(item.get('severity', 'info')).upper())}] {escape(str(item.get('title', 'indicator')))}"
            for item in host_passive[:8]
        )
        title = (
            f"<b>{escape(h.hostname)}</b><br>{escape(h.device_type)}<br>"
            f"Platform: {escape(h.os_family)} ({escape(h.os_confidence)})<br>"
            f"Fingerprint: {escape(h.os_guess)}<br>"
            f"Roles: {escape(', '.join(h.roles) or 'asset')}<br>MAC: {escape(h.mac_address)}<br>"
            f"Vendor: {escape(h.vendor)}<br>Material risks: {len(material)}{risk_lines}"
            f"<br>Passive indicators: {len(host_passive)}{passive_lines}"
        )
        shape = "diamond" if "gateway" in h.roles else ("box" if "dns-server" in h.roles else "dot")
        g.add_node(h.ip, label=f"{h.ip}\n{h.os_family}\n{h.device_type}", title=title, color=severity_color[worst], shape=shape, size=28)
        for port, svc in h.open_ports.items():
            node = f"{h.ip}:{port}"
            g.add_node(node, label=f"{port}\n{svc}", title=f"{h.ip}:{port} {escape(svc)}", color="#93c5fd", shape="box", size=15)
            g.add_edge(h.ip, node, title="reachable service", color="#94a3b8")
        for wf in h.web_findings[:10]:
            node = wf.url
            g.add_node(node, label=wf.url.split("://")[-1][:32], title=f"{wf.status_code} {escape(wf.url)}<br>{escape(wf.title)}", color="#c4b5fd", shape="box", size=13)
            g.add_edge(h.ip, node, title="web surface", color="#a78bfa")
        for share in h.shares:
            node = f"share:{h.ip}:{share.protocol}:{share.name}"
            g.add_node(
                node,
                label=f"{share.protocol}\n{share.name}"[:64],
                title=(
                    f"{escape(share.protocol)} share/export {escape(share.name)}<br>"
                    f"Anonymous: {escape(share.anonymous_access)}<br>Clients: {escape(share.allowed_clients)}"
                ),
                color="#f0abfc",
                shape="database",
                size=16,
            )
            g.add_edge(h.ip, node, title="discovered file share/export", color="#d946ef")

    graph_links = {}
    for link in report.topology_links:
        key = tuple(sorted((link.source, link.target)))
        graph_links.setdefault(key, []).append(link)
    for (source, target), links in graph_links.items():
        for endpoint in (source, target):
            if endpoint not in g:
                endpoint_findings = passive_by_ip.get(endpoint, [])
                endpoint_worst = next(
                    (
                        level
                        for level in ("critical", "high", "medium", "low", "info")
                        if any(item.get("severity") == level for item in endpoint_findings)
                    ),
                    "info",
                )
                finding_lines = "".join(
                    f"<br>[{escape(str(item.get('severity', 'info')).upper())}] {escape(str(item.get('title', 'passive indicator')))}"
                    for item in endpoint_findings[:8]
                )
                g.add_node(
                    endpoint,
                    label=endpoint,
                    title=f"Endpoint from topology/passive observation<br>Passive indicators: {len(endpoint_findings)}{finding_lines}",
                    color=severity_color[endpoint_worst] if endpoint_findings else "#10b981",
                    shape="dot" if endpoint_findings else "diamond",
                    size=26 if endpoint_findings else 24,
                )
        observed = any(link.confidence == "high" for link in links)
        passive_observed = any(link.relationship.startswith("observed ") and "traffic" in link.relationship for link in links)
        title = "<br>".join(f"{escape(link.relationship)}: {escape(link.evidence)} ({link.confidence})" for link in links)
        g.add_edge(
            source,
            target,
            title=title,
            color="#8b5cf6" if passive_observed else "#16a34a" if observed else "#94a3b8",
            dashes=not observed,
            width=3 if passive_observed else 2,
            relationship="passive-flow" if passive_observed else "topology",
        )

    try:
        net = Network(height="850px", width="100%", notebook=False, directed=False, select_menu=True, filter_menu=True)
    except TypeError:
        net = Network(height="850px", width="100%", notebook=False, directed=False)
    net.from_nx(g)
    net.show_buttons(filter_=["physics"])
    try:
        net.write_html(str(path))
    except OSError as exc:
        raise _output_error(d, exc) from exc
    return str(path)
