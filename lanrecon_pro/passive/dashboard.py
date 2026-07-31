from __future__ import annotations

import time
from collections.abc import Callable

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from .analyzer import PassiveAnalyzer
from .flow_tracker import ADMIN_PORTS


def _render(analyzer: PassiveAnalyzer, interface: str, remaining: float | None) -> Group:
    metrics = analyzer.metrics_snapshot()
    metrics.flows_tracked = analyzer.tracker.flow_count
    summary = Table.grid(expand=True)
    summary.add_column(style="cyan")
    summary.add_column(style="bright_white", justify="right")
    for label, value in (
        ("Interface", interface),
        ("Packets observed / accepted", f"{metrics.packets_observed} / {metrics.packets_accepted}"),
        ("Queue depth / peak / drops", f"{metrics.queue_depth} / {metrics.queue_peak} / {metrics.queue_drops}"),
        ("Flows / findings", f"{metrics.flows_tracked} / {metrics.findings_emitted}"),
        ("Parser / detector errors", f"{metrics.parser_errors} / {metrics.detector_errors}"),
        ("Remaining", f"{max(0.0, remaining):.1f}s" if remaining is not None else "until interrupted"),
    ):
        summary.add_row(label, str(value))

    findings = Table(expand=True)
    findings.add_column("Severity", width=9)
    findings.add_column("Finding")
    findings.add_column("Source")
    findings.add_column("Count", justify="right", width=7)
    finding_snapshot = analyzer.findings_snapshot()
    for finding in finding_snapshot[:8]:
        style = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}.get(finding.severity, "dim")
        findings.add_row(f"[{style}]{finding.severity.upper()}[/{style}]", finding.title, finding.source_ip or "unknown", str(finding.count))
    if not finding_snapshot:
        findings.add_row("INFO", "No passive findings yet", "-", "0")

    admin_flows = Table(expand=True)
    admin_flows.add_column("Administrative flow")
    admin_flows.add_column("Protocol", width=14)
    admin_flows.add_column("State", width=18)
    admin_flows.add_column("Packets", justify="right", width=8)
    active_admin = [flow for flow in analyzer.tracker.snapshot(limit=100) if flow.destination_port in ADMIN_PORTS and not flow.self_generated][:5]
    for flow in active_admin:
        admin_flows.add_row(
            f"{flow.source_ip} → {flow.destination_ip}:{flow.destination_port}",
            flow.application_protocol,
            flow.tcp_state,
            str(flow.packets),
        )
    if not active_admin:
        admin_flows.add_row("No non-self administrative flows", "-", "-", "0")
    detector_stats = analyzer.detector_statistics_snapshot()
    if detector_stats:
        admin_flows.caption = "Detector hits: " + ", ".join(f"{key}={value}" for key, value in sorted(detector_stats.items())[:6])
    return Group(
        Panel(summary, title="LANRecon Passive Monitor", border_style="cyan"),
        Panel(findings, title="Recent deduplicated findings", border_style="blue"),
        Panel(admin_flows, title="Active administrative flows and detector metrics", border_style="magenta"),
    )


def wait_with_dashboard(
    analyzer: PassiveAnalyzer,
    interface: str,
    duration: float | None,
    stop_requested: Callable[[], bool],
    console: Console | None = None,
) -> None:
    output = console or Console()
    started = time.monotonic()
    interactive = bool(output.is_terminal)
    if not interactive:
        while not stop_requested() and (duration is None or time.monotonic() - started < duration):
            time.sleep(0.2)
        return
    with Live(_render(analyzer, interface, duration), console=output, refresh_per_second=4, transient=False) as live:
        while not stop_requested():
            elapsed = time.monotonic() - started
            remaining = None if duration is None else duration - elapsed
            if remaining is not None and remaining <= 0:
                break
            live.update(_render(analyzer, interface, remaining), refresh=True)
            time.sleep(0.25)
