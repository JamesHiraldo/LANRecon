from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional

@dataclass
class NetworkProfile:
    interface: str = "unknown"
    hostname: str = "unknown"
    local_ip: str = "unknown"
    netmask: str = "unknown"
    cidr: str = "unknown"
    gateway: str = "unknown"
    dns_servers: List[str] = field(default_factory=list)
    dns_search_domains: List[str] = field(default_factory=list)
    routes: List[Dict[str, str]] = field(default_factory=list)
    mac_address: str = "unknown"
    public_ip: str = "unknown"
    os_hint: str = "unknown"

@dataclass
class WebFinding:
    url: str
    status_code: int
    title: str = ""
    finding: str = ""
    tls_certificate_status: str = "not_applicable"

@dataclass
class RiskFinding:
    severity: str
    category: str
    finding: str
    evidence: str
    recommendation: str
    confidence: str = "high"
    source_type: str = "active"
    evidence_type: str = "active_assessment"
    cve_ids: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)

@dataclass
class DNSRecord:
    name: str
    record_type: str
    value: str
    source: str = "system resolver"

@dataclass
class TopologyLink:
    source: str
    target: str
    relationship: str
    evidence: str
    confidence: str

@dataclass
class ARPEntry:
    ip: str
    mac_address: str
    vendor: str = "unknown"
    source: str = "operating-system neighbor cache"

@dataclass
class RouteHop:
    ttl: int
    ip: str
    hostname: str = "unknown"
    rtt_ms: str = "unknown"

@dataclass
class ShareFinding:
    protocol: str
    name: str
    share_type: str = "unknown"
    anonymous_access: str = "unknown"
    allowed_clients: str = "unknown"
    evidence: str = ""

@dataclass
class LocalSecurityProfile:
    firewall_state: str = "unknown"
    firewall_product: str = "unknown"
    firewall_details: List[str] = field(default_factory=list)
    firewall_rule_summary: Dict[str, int] = field(default_factory=dict)
    listening_tcp_ports: List[int] = field(default_factory=list)
    note: str = "Local, read-only inspection only; remote firewall rules require authenticated administration."

@dataclass
class HostResult:
    ip: str
    hostname: str = "unknown"
    mac_address: str = "unknown"
    vendor: str = "unknown"
    device_type: str = "unknown"
    os_guess: str = "unknown"
    os_family: str = "unknown"
    os_confidence: str = "low"
    fingerprint_source: str = "passive heuristic"
    roles: List[str] = field(default_factory=list)
    dns_names: List[str] = field(default_factory=list)
    route_hops: List[RouteHop] = field(default_factory=list)
    shares: List[ShareFinding] = field(default_factory=list)
    open_ports: Dict[int, str] = field(default_factory=dict)
    service_details: Dict[int, Dict[str, str]] = field(default_factory=dict)
    web_findings: List[WebFinding] = field(default_factory=list)
    risks: List[RiskFinding] = field(default_factory=list)
    passive_observed_protocols: List[str] = field(default_factory=list)
    passive_evidence_sources: List[str] = field(default_factory=list)

@dataclass
class ScanReport:
    profile: NetworkProfile
    hosts: List[HostResult]
    summary: Dict[str, int] = field(default_factory=dict)
    dns_records: List[DNSRecord] = field(default_factory=list)
    topology_links: List[TopologyLink] = field(default_factory=list)
    local_security: LocalSecurityProfile = field(default_factory=LocalSecurityProfile)
    network_risks: List[RiskFinding] = field(default_factory=list)
    arp_entries: List[ARPEntry] = field(default_factory=list)
    scan_options: Dict[str, object] = field(default_factory=dict)
    passive_monitoring: Optional[Dict[str, object]] = None

    def to_dict(self):
        return asdict(self)
