from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Direction(str, Enum):
    INTERNAL_TO_INTERNAL = "internal_to_internal"
    LOCAL_TO_INTERNAL = "local_to_internal"
    INTERNAL_TO_LOCAL = "internal_to_local"
    INTERNAL_TO_EXTERNAL = "internal_to_external"
    EXTERNAL_TO_INTERNAL_VISIBLE = "external_to_internal_visible"
    BROADCAST = "broadcast"
    MULTICAST = "multicast"
    LINK_LOCAL = "link_local"
    UNKNOWN = "unknown"


class PassiveProfile(str, Enum):
    QUIET = "quiet"
    BALANCED = "balanced"
    STRICT = "strict"


@dataclass(slots=True)
class CaptureInterface:
    name: str
    description: str = ""
    addresses: list[str] = field(default_factory=list)
    is_up: bool = False
    capture_capable: bool | None = None


@dataclass(slots=True)
class PacketEvent:
    timestamp: float
    interface: str
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int | None = None
    dst_port: int | None = None
    transport: str = "OTHER"
    application: str = "unknown"
    packet_length: int = 0
    tcp_flags: str = ""
    payload_sample: bytes = b""
    src_mac: str = ""
    dst_mac: str = ""
    vlan_id: int | None = None
    direction: Direction = Direction.UNKNOWN
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class PassiveFinding:
    id: str
    title: str
    severity: str
    confidence: str
    source: str
    first_seen: float
    last_seen: float
    count: int = 1
    source_ip: str = ""
    destination_ip: str = ""
    source_port: int | None = None
    destination_port: int | None = None
    transport: str = ""
    application_protocol: str = "unknown"
    affected_assets: list[str] = field(default_factory=list)
    asset_roles: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    explanation: str = ""
    remediation: str = ""
    mitre_attack: list[str] = field(default_factory=list)
    may_be_benign: str = ""
    dedup_key: str = ""
    severity_reasons: list[str] = field(default_factory=list)
    source_type: str = "passive"
    evidence_type: str = "observed_network_traffic"
    correlated_active_exposure: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PassiveFlow:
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
    self_generated: bool = False


@dataclass(slots=True)
class PassiveMetrics:
    packets_observed: int = 0
    packets_accepted: int = 0
    packets_ignored: int = 0
    queue_drops: int = 0
    parser_errors: int = 0
    detector_errors: int = 0
    queue_depth: int = 0
    queue_peak: int = 0
    flows_tracked: int = 0
    findings_emitted: int = 0


@dataclass(slots=True)
class PassiveReport:
    enabled: bool = False
    interface: str = ""
    started_at: str = ""
    ended_at: str = ""
    duration_seconds: float = 0.0
    promiscuous: bool = False
    capture_filter: str = ""
    profile: str = PassiveProfile.BALANCED.value
    settings: dict[str, Any] = field(default_factory=dict)
    metrics: PassiveMetrics = field(default_factory=PassiveMetrics)
    limitations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    flows: list[PassiveFlow] = field(default_factory=list)
    findings: list[PassiveFinding] = field(default_factory=list)
    detector_statistics: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PassiveSettings:
    profile: PassiveProfile = PassiveProfile.BALANCED
    lateral_window: int = 120
    lateral_threshold: int = 5
    scan_threshold: int = 12
    credential_detection: bool = True
    max_flows: int = 10_000
    max_findings: int = 2_000
    max_evidence_per_finding: int = 5
    trusted_management_hosts: set[str] = field(default_factory=set)
    trusted_dns_servers: set[str] = field(default_factory=set)
    ignored_hosts: set[str] = field(default_factory=set)
    ignored_detectors: set[str] = field(default_factory=set)
    gateway_ip: str = ""
    gateway_mac: str = ""


@dataclass(slots=True)
class ExpectedProbe:
    source_ip: str
    destination_ip: str
    transport: str
    destination_port: int | None
    started_at: float
    expires_at: float
    module: str


@dataclass(slots=True)
class AuthorizedARPObservation:
    local_mac: str
    target_ip: str
    target_mac: str
    gateway_ip: str
    gateway_mac: str
    authorization_reference: str
    started_at: float
    expires_at: float
    restoring: bool = False
