from __future__ import annotations

import threading
from collections import OrderedDict, deque
from dataclasses import dataclass

from .models import PacketEvent, PassiveFlow


ADMIN_PORTS = frozenset(
    {22, 23, 111, 135, 139, 445, 902, 2375, 2376, 3389, 5985, 5986, 6443, 8006}
    | set(range(5900, 6000))
)


@dataclass(slots=True)
class RecentObservation:
    timestamp: float
    source_ip: str
    destination_ip: str
    destination_port: int | None
    transport: str
    application: str
    tcp_flags: str
    self_generated: bool


@dataclass(slots=True)
class _MutableFlow:
    source_ip: str
    destination_ip: str
    source_port: int | None
    destination_port: int | None
    transport: str
    application_protocol: str
    direction: str
    first_seen: float
    last_seen: float
    packets: int = 0
    bytes: int = 0
    tcp_state: str = "observed"
    resets: int = 0
    self_generated: bool = False


class FlowTracker:
    """Thread-safe, bounded metadata-only flow and recent-observation state."""

    def __init__(self, max_flows: int = 10_000, max_recent: int = 50_000) -> None:
        self.max_flows = max(100, max_flows)
        self._flows: OrderedDict[tuple[object, ...], _MutableFlow] = OrderedDict()
        self._recent: deque[RecentObservation] = deque(maxlen=max(1_000, max_recent))
        self._lock = threading.RLock()

    @staticmethod
    def _key(event: PacketEvent) -> tuple[object, ...]:
        return (
            event.src_ip,
            event.dst_ip,
            event.src_port,
            event.dst_port,
            event.transport,
            event.application,
        )

    @staticmethod
    def _next_tcp_state(current: str, flags: str, resets: int) -> tuple[str, int]:
        upper = flags.upper()
        if "R" in upper:
            resets += 1
            return ("repeated_reset" if resets >= 3 else "reset", resets)
        if "F" in upper:
            return "closed", resets
        if "S" in upper and "A" in upper:
            return "syn_ack_seen", resets
        if "S" in upper:
            return "syn_seen", resets
        if "A" in upper and current in {"syn_seen", "syn_ack_seen", "observed"}:
            return "likely_established", resets
        return current, resets

    def observe(self, event: PacketEvent, self_generated: bool = False) -> None:
        key = self._key(event)
        with self._lock:
            flow = self._flows.get(key)
            if flow is None:
                if len(self._flows) >= self.max_flows:
                    self._flows.popitem(last=False)
                flow = _MutableFlow(
                    source_ip=event.src_ip,
                    destination_ip=event.dst_ip,
                    source_port=event.src_port,
                    destination_port=event.dst_port,
                    transport=event.transport,
                    application_protocol=event.application,
                    direction=event.direction.value,
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                    self_generated=self_generated,
                )
                self._flows[key] = flow
            else:
                self._flows.move_to_end(key)
            flow.last_seen = max(flow.last_seen, event.timestamp)
            flow.packets += 1
            flow.bytes += max(0, event.packet_length)
            flow.self_generated = flow.self_generated or self_generated
            if event.transport == "TCP":
                flow.tcp_state, flow.resets = self._next_tcp_state(flow.tcp_state, event.tcp_flags, flow.resets)
            self._recent.append(
                RecentObservation(
                    timestamp=event.timestamp,
                    source_ip=event.src_ip,
                    destination_ip=event.dst_ip,
                    destination_port=event.dst_port,
                    transport=event.transport,
                    application=event.application,
                    tcp_flags=event.tcp_flags,
                    self_generated=self_generated,
                )
            )

    def recent_for_source(self, source_ip: str, now: float, window: float) -> list[RecentObservation]:
        cutoff = now - window
        with self._lock:
            return [item for item in self._recent if item.timestamp >= cutoff and item.source_ip == source_ip and not item.self_generated]

    def admin_summary(self, source_ip: str, now: float, window: float) -> dict[str, object]:
        recent = [item for item in self.recent_for_source(source_ip, now, window) if item.destination_port in ADMIN_PORTS]
        destinations = {item.destination_ip for item in recent if item.destination_ip}
        protocols = {item.application for item in recent if item.application != "unknown"}
        ports = {item.destination_port for item in recent if item.destination_port is not None}
        resets = sum(1 for item in recent if "R" in item.tcp_flags.upper())
        return {
            "observations": len(recent),
            "destinations": destinations,
            "protocols": protocols,
            "ports": ports,
            "resets": resets,
        }

    def fan_in(self, destination_ip: str, now: float, window: float) -> set[str]:
        cutoff = now - window
        with self._lock:
            return {
                item.source_ip
                for item in self._recent
                if item.timestamp >= cutoff
                and item.destination_ip == destination_ip
                and item.destination_port in ADMIN_PORTS
                and not item.self_generated
            }

    def snapshot(self, limit: int = 500) -> list[PassiveFlow]:
        with self._lock:
            ranked = sorted(self._flows.values(), key=lambda flow: (flow.packets, flow.last_seen), reverse=True)[: max(0, limit)]
            return [
                PassiveFlow(
                    source_ip=flow.source_ip,
                    destination_ip=flow.destination_ip,
                    source_port=flow.source_port,
                    destination_port=flow.destination_port,
                    transport=flow.transport,
                    application_protocol=flow.application_protocol,
                    direction=flow.direction,
                    first_seen=flow.first_seen,
                    last_seen=flow.last_seen,
                    packets=flow.packets,
                    bytes=flow.bytes,
                    tcp_state=flow.tcp_state,
                    self_generated=flow.self_generated,
                )
                for flow in ranked
            ]

    @property
    def flow_count(self) -> int:
        with self._lock:
            return len(self._flows)
