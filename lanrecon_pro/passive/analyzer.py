from __future__ import annotations

import logging
import queue
import threading
from collections import Counter, OrderedDict
from dataclasses import replace
from datetime import datetime, timezone
from typing import Iterable

from .correlator import AuthorizedARPRegistry, ExpectedProbeRegistry
from .detectors import DetectorContext, PassiveDetector, apply_trust_policy, default_detectors
from .flow_tracker import FlowTracker
from .models import PacketEvent, PassiveFinding, PassiveMetrics, PassiveReport, PassiveSettings
from .privacy import redact_text


LOGGER = logging.getLogger(__name__)
_SENTINEL = object()


class PassiveAnalyzer:
    """Bounded producer/consumer analyzer with explicitly managed workers."""

    def __init__(
        self,
        settings: PassiveSettings,
        queue_size: int = 4096,
        workers: int = 2,
        detectors: Iterable[PassiveDetector] | None = None,
        expected_probes: ExpectedProbeRegistry | None = None,
        authorized_arp: AuthorizedARPRegistry | None = None,
    ) -> None:
        self.settings = settings
        self.queue_size = max(64, queue_size)
        self.worker_count = max(1, min(workers, 16))
        self.queue: queue.Queue[PacketEvent | object] = queue.Queue(maxsize=self.queue_size)
        self.tracker = FlowTracker(max_flows=settings.max_flows)
        self.expected_probes = expected_probes or ExpectedProbeRegistry()
        self.authorized_arp = authorized_arp or AuthorizedARPRegistry()
        self.detectors = list(detectors) if detectors is not None else default_detectors(settings)
        self.context = DetectorContext(tracker=self.tracker, settings=settings)
        self.metrics = PassiveMetrics()
        self._metrics_lock = threading.Lock()
        self._findings: OrderedDict[str, PassiveFinding] = OrderedDict()
        self._findings_lock = threading.Lock()
        self._detector_statistics: Counter[str] = Counter()
        self._statistics_lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self._started = False
        self._stopping = threading.Event()

    def start(self) -> None:
        if self._started:
            return
        self._stopping.clear()
        self._threads = [
            threading.Thread(target=self._worker, name=f"lanrecon-passive-{index + 1}", daemon=False)
            for index in range(self.worker_count)
        ]
        for thread in self._threads:
            thread.start()
        self._started = True

    def note_observed(self) -> None:
        with self._metrics_lock:
            self.metrics.packets_observed += 1

    def note_ignored(self) -> None:
        with self._metrics_lock:
            self.metrics.packets_ignored += 1

    def note_parser_error(self) -> None:
        with self._metrics_lock:
            self.metrics.parser_errors += 1

    def submit(self, event: PacketEvent) -> bool:
        if not self._started or self._stopping.is_set():
            self.note_ignored()
            return False
        try:
            self.queue.put_nowait(event)
        except queue.Full:
            with self._metrics_lock:
                self.metrics.queue_drops += 1
            return False
        with self._metrics_lock:
            self.metrics.packets_accepted += 1
            depth = self.queue.qsize()
            self.metrics.queue_depth = depth
            self.metrics.queue_peak = max(self.metrics.queue_peak, depth)
        return True

    def update_asset_roles(self, roles: dict[str, set[str]]) -> None:
        self.context.replace_roles(roles)

    def _record_finding(self, finding: PassiveFinding) -> None:
        finding = apply_trust_policy(finding, self.settings)
        finding.evidence = [redact_text(value) for value in finding.evidence if value][: self.settings.max_evidence_per_finding]
        if not finding.dedup_key:
            finding.dedup_key = f"{finding.id}:{finding.source_ip}:{finding.destination_ip}:{finding.destination_port}"
        with self._findings_lock:
            existing = self._findings.get(finding.dedup_key)
            if existing is not None:
                existing.count += finding.count
                existing.last_seen = max(existing.last_seen, finding.last_seen)
                for evidence in finding.evidence:
                    if evidence not in existing.evidence and len(existing.evidence) < self.settings.max_evidence_per_finding:
                        existing.evidence.append(evidence)
                return
            if len(self._findings) >= self.settings.max_findings:
                with self._statistics_lock:
                    self._detector_statistics["findings_dropped_at_limit"] += 1
                return
            self._findings[finding.dedup_key] = finding
            with self._statistics_lock:
                self._detector_statistics[finding.id] += 1
            with self._metrics_lock:
                self.metrics.findings_emitted = len(self._findings)

    def _worker(self) -> None:
        while True:
            try:
                item = self.queue.get(timeout=0.25)
            except queue.Empty:
                if self._stopping.is_set():
                    return
                continue
            try:
                if item is _SENTINEL:
                    return
                event = item
                if not isinstance(event, PacketEvent):
                    continue
                if event.src_ip in self.settings.ignored_hosts or event.dst_ip in self.settings.ignored_hosts:
                    self.note_ignored()
                    continue
                authorized_arp_label = self.authorized_arp.match(event)
                if authorized_arp_label:
                    self.tracker.observe(event, self_generated=True)
                    with self._statistics_lock:
                        self._detector_statistics[authorized_arp_label] += 1
                    continue
                expected = self.expected_probes.match(event)
                self_generated = expected is not None
                self.tracker.observe(event, self_generated=self_generated)
                if self_generated:
                    with self._statistics_lock:
                        self._detector_statistics["SELF_GENERATED_SCAN_TRAFFIC"] += 1
                    continue
                for detector in self.detectors:
                    try:
                        for finding in detector.analyze(event, self.context):
                            self._record_finding(finding)
                    except Exception as exc:  # detector isolation is a deliberate lifecycle boundary
                        LOGGER.warning("Passive detector %s failed: %s", getattr(detector, "detector_id", type(detector).__name__), exc)
                        with self._metrics_lock:
                            self.metrics.detector_errors += 1
            finally:
                self.queue.task_done()
                with self._metrics_lock:
                    self.metrics.queue_depth = self.queue.qsize()

    def stop(self) -> None:
        if not self._started:
            return
        self._stopping.set()
        for _ in self._threads:
            while True:
                try:
                    self.queue.put(_SENTINEL, timeout=0.25)
                    break
                except queue.Full:
                    continue

    def join(self, timeout: float | None = None) -> None:
        for thread in self._threads:
            thread.join(timeout=timeout)
        if any(thread.is_alive() for thread in self._threads):
            raise TimeoutError("passive analyzer workers did not stop cleanly")
        self._started = False

    def findings_snapshot(self) -> list[PassiveFinding]:
        severity_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        with self._findings_lock:
            snapshot = [
                replace(
                    finding,
                    affected_assets=list(finding.affected_assets),
                    asset_roles=list(finding.asset_roles),
                    evidence=list(finding.evidence),
                    mitre_attack=list(finding.mitre_attack),
                    severity_reasons=list(finding.severity_reasons),
                )
                for finding in self._findings.values()
            ]
            return sorted(
                snapshot,
                key=lambda finding: (severity_rank.get(finding.severity, 0), finding.last_seen),
                reverse=True,
            )

    def metrics_snapshot(self) -> PassiveMetrics:
        with self._metrics_lock:
            return PassiveMetrics(**{
                field: getattr(self.metrics, field)
                for field in PassiveMetrics.__dataclass_fields__
            })

    def detector_statistics_snapshot(self) -> dict[str, int]:
        with self._statistics_lock:
            return dict(self._detector_statistics)

    def build_report(
        self,
        interface: str,
        started_at: float,
        ended_at: float,
        promiscuous: bool,
        capture_filter: str,
        warnings: list[str] | None = None,
    ) -> PassiveReport:
        metrics = self.metrics_snapshot()
        flows = self.tracker.snapshot()
        metrics.flows_tracked = self.tracker.flow_count
        metrics.findings_emitted = len(self.findings_snapshot())
        return PassiveReport(
            enabled=True,
            interface=interface,
            started_at=datetime.fromtimestamp(started_at, tz=timezone.utc).isoformat(),
            ended_at=datetime.fromtimestamp(ended_at, tz=timezone.utc).isoformat(),
            duration_seconds=round(max(0.0, ended_at - started_at), 3),
            promiscuous=promiscuous,
            capture_filter=capture_filter,
            profile=self.settings.profile.value,
            settings={
                "lateral_window": self.settings.lateral_window,
                "lateral_threshold": self.settings.lateral_threshold,
                "scan_threshold": self.settings.scan_threshold,
                "credential_detection": self.settings.credential_detection,
                "max_flows": self.settings.max_flows,
                "max_findings": self.settings.max_findings,
                "trusted_management_host_count": len(self.settings.trusted_management_hosts),
                "trusted_dns_server_count": len(self.settings.trusted_dns_servers),
                "ignored_host_count": len(self.settings.ignored_hosts),
                "ignored_detectors": sorted(self.settings.ignored_detectors),
            },
            metrics=metrics,
            limitations=[
                "On a switched network, an endpoint normally sees only its own, broadcast, multicast, and mirrored traffic.",
                "Passive heuristics describe observed traffic patterns; they do not prove compromise, authentication success, exploitability, or complete topology.",
                "Encrypted application contents are not inspected, and bounded transient samples are discarded after analysis.",
            ],
            warnings=list(warnings or []),
            flows=flows,
            findings=self.findings_snapshot(),
            detector_statistics=self.detector_statistics_snapshot(),
        )
