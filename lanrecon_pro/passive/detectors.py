from __future__ import annotations

import hashlib
import math
import re
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Callable, Protocol

from .flow_tracker import ADMIN_PORTS, FlowTracker
from .models import Direction, PacketEvent, PassiveFinding, PassiveProfile, PassiveSettings
from .privacy import masked_dns_name, payload_text, redacted_indicator


_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")


def _downgrade(severity: str) -> str:
    try:
        return _SEVERITY_ORDER[max(0, _SEVERITY_ORDER.index(severity) - 1)]
    except ValueError:
        return severity


@dataclass(slots=True)
class DetectorContext:
    tracker: FlowTracker
    settings: PassiveSettings
    asset_roles: dict[str, set[str]] = field(default_factory=dict)
    asset_lock: threading.RLock = field(default_factory=threading.RLock)

    def roles_for(self, address: str) -> set[str]:
        with self.asset_lock:
            return set(self.asset_roles.get(address, set()))

    def add_role(self, address: str, role: str) -> None:
        with self.asset_lock:
            self.asset_roles.setdefault(address, set()).add(role)

    def replace_roles(self, roles: dict[str, set[str]]) -> None:
        with self.asset_lock:
            for address, values in roles.items():
                self.asset_roles.setdefault(address, set()).update(values)


class PassiveDetector(Protocol):
    detector_id: str

    def analyze(self, event: PacketEvent, context: DetectorContext) -> list[PassiveFinding]: ...


_REGISTERED_DETECTORS: list[Callable[[], PassiveDetector]] = []


def register_passive_detector(factory: Callable[[], PassiveDetector]) -> None:
    """Register a metadata-only detector factory for this process."""
    if factory not in _REGISTERED_DETECTORS:
        _REGISTERED_DETECTORS.append(factory)


def _finding(
    event: PacketEvent,
    detector_id: str,
    title: str,
    severity: str,
    confidence: str,
    evidence: str,
    explanation: str,
    remediation: str,
    dedup_suffix: str = "",
    reasons: list[str] | None = None,
    may_be_benign: str = "",
    mitre: list[str] | None = None,
) -> PassiveFinding:
    return PassiveFinding(
        id=detector_id,
        title=title,
        severity=severity,
        confidence=confidence,
        source="LANRecon passive detector",
        first_seen=event.timestamp,
        last_seen=event.timestamp,
        source_ip=event.src_ip,
        destination_ip=event.dst_ip,
        source_port=event.src_port,
        destination_port=event.dst_port,
        transport=event.transport,
        application_protocol=event.application,
        affected_assets=[value for value in (event.src_ip, event.dst_ip) if value],
        evidence=[evidence[:240]],
        explanation=explanation,
        remediation=remediation,
        mitre_attack=mitre or [],
        may_be_benign=may_be_benign,
        dedup_key=f"{detector_id}:{event.src_ip}:{event.dst_ip}:{event.dst_port}:{dedup_suffix}",
        severity_reasons=reasons or [],
    )


class CredentialExposureDetector:
    detector_id = "passive.cleartext_credential_material"

    _patterns = (
        (re.compile(r"(?im)^Authorization:\s*Basic\s+\S+"), "HTTP Basic authorization header"),
        (re.compile(r"(?i)(?:^|[?&])(password|passwd|pass|pwd|token|secret)="), "sensitive HTTP query parameter"),
        (re.compile(r"(?i)(?:^|[&;\s])(password|passwd|pass|pwd)="), "sensitive form field"),
        (re.compile(r"(?im)^(USER|PASS)\s+\S+"), "cleartext FTP/POP3 credential command"),
        (re.compile(r"(?im)^\S+\s+LOGIN\s+\S+\s+\S+"), "IMAP LOGIN command"),
        (re.compile(r"(?im)^AUTH\s+(?:PLAIN|LOGIN)\b"), "cleartext authentication command"),
        (re.compile(r"(?im)^AUTH\s+\S+"), "Redis AUTH command"),
    )

    def analyze(self, event: PacketEvent, context: DetectorContext) -> list[PassiveFinding]:
        if not context.settings.credential_detection or not event.payload_sample:
            return []
        if event.application not in {"http", "ftp", "telnet", "pop3", "imap", "smtp", "ldap", "redis", "unknown"}:
            return []
        text = payload_text(event.payload_sample[:768])
        for pattern, label in self._patterns:
            if pattern.search(text):
                return [
                    _finding(
                        event,
                        self.detector_id,
                        "Possible credential material observed on a cleartext channel",
                        "high",
                        "high",
                        redacted_indicator(label, event.application),
                        "Packet metadata contained a protocol-specific credential indicator. LANRecon discarded the credential value and does not claim the login succeeded.",
                        "Replace the cleartext protocol with an encrypted alternative, rotate any possibly exposed secret, and review the endpoints involved.",
                        dedup_suffix=label,
                        reasons=["Protocol-specific credential syntax was present in captured bytes", "Transport was not identified as encrypted"],
                        may_be_benign="A test fixture or intentionally isolated legacy system can produce this pattern.",
                        mitre=["T1040 Network Sniffing"],
                    )
                ]
        if event.application == "ldap" and b"simple" in event.payload_sample.lower()[:256]:
            return [
                _finding(
                    event,
                    self.detector_id,
                    "Possible LDAP simple-bind credential material observed",
                    "high",
                    "medium",
                    redacted_indicator("LDAP simple-bind marker", "ldap"),
                    "A bounded LDAP sample resembled a simple bind; no credential value was retained and bind success is unknown.",
                    "Require LDAP signing and channel binding or LDAPS, then review directory authentication telemetry.",
                    dedup_suffix="ldap-simple-bind",
                    reasons=["Cleartext LDAP destination and simple-bind marker observed"],
                    may_be_benign="Binary LDAP parsing is intentionally conservative; confirm in server logs.",
                )
            ]
        return []


class WeakProtocolDetector:
    detector_id = "passive.weak_or_legacy_protocol"

    _protocols = {
        "ftp": ("medium", "FTP carries commands and authentication without transport encryption."),
        "telnet": ("high", "Telnet is an unencrypted remote administration protocol."),
        "pop3": ("medium", "POP3 is unencrypted unless upgraded with TLS."),
        "imap": ("medium", "IMAP is unencrypted unless upgraded with TLS."),
        "ldap": ("medium", "LDAP on TCP/389 may be unsigned or unencrypted."),
        "smb1": ("high", "SMBv1 protocol bytes were observed."),
        "netbios": ("low", "Legacy NetBIOS session traffic was observed."),
        "llmnr": ("low", "LLMNR name-resolution fallback was observed."),
        "nbns": ("low", "NBNS name-resolution fallback was observed."),
        "tftp": ("medium", "TFTP has no built-in confidentiality or authentication."),
        "redis": ("medium", "Redis traffic was observed; exposure and authentication state are unknown."),
        "vnc": ("medium", "VNC remote-control traffic was observed; encryption depends on configuration."),
        "rsh": ("high", "Legacy remote-shell traffic was observed."),
        "rlogin": ("high", "Legacy remote-login traffic was observed."),
        "docker-api": ("high", "Unencrypted Docker API traffic was observed."),
        "mysql": ("low", "Database traffic was observed; service exposure and authentication state are unknown."),
        "postgresql": ("low", "Database traffic was observed; service exposure and authentication state are unknown."),
        "mssql": ("low", "Database traffic was observed; service exposure and authentication state are unknown."),
        "oracle": ("low", "Database traffic was observed; service exposure and authentication state are unknown."),
        "mongodb": ("low", "Database traffic was observed; service exposure and authentication state are unknown."),
        "elasticsearch": ("medium", "Elasticsearch traffic was observed; service exposure and authorization state are unknown."),
        "memcached": ("medium", "Memcached traffic was observed; service exposure and authorization state are unknown."),
    }

    def analyze(self, event: PacketEvent, context: DetectorContext) -> list[PassiveFinding]:
        protocol = event.application
        if protocol in {"mdns", "ssdp", "dhcp", "ntp", "dns"}:
            return []
        if protocol in self._protocols:
            severity, reason = self._protocols[protocol]
            if protocol in {"llmnr", "nbns"} and context.settings.profile == PassiveProfile.QUIET:
                return []
            return [
                _finding(
                    event,
                    self.detector_id,
                    f"Observed {protocol.upper()} traffic",
                    severity,
                    "high" if protocol == "smb1" else "medium",
                    f"Observed {event.transport} traffic identified as {protocol}; no session content retained",
                    reason + " This is observed use, not proof that the service is broadly exposed.",
                    "Disable the legacy protocol where feasible, restrict it to required peers, and use an encrypted replacement.",
                    dedup_suffix=protocol,
                    reasons=[reason],
                    may_be_benign="Legacy discovery or a documented compatibility dependency may be expected on some LANs.",
                )
            ]
        tls_version = str(event.details.get("tls_record_version", ""))
        if tls_version in {"SSLv3", "TLS1.0", "TLS1.1"}:
            return [
                _finding(
                    event,
                    self.detector_id,
                    f"Legacy TLS record version observed ({tls_version})",
                    "medium",
                    "medium",
                    f"{tls_version} record-layer value observed; negotiated version and cipher were not confirmed",
                    "The record-layer value can indicate legacy TLS but can differ from the final negotiated version.",
                    "Confirm at the endpoint and require TLS 1.2 or newer with organization-approved cipher suites.",
                    dedup_suffix=tls_version,
                    reasons=["Legacy TLS record-layer version observed"],
                    may_be_benign="A compatibility record version can appear in a modern ClientHello; validate the negotiated session.",
                )
            ]
        selected_cipher = str(event.details.get("tls_selected_cipher", ""))
        if selected_cipher:
            return [
                _finding(
                    event,
                    self.detector_id,
                    "Weak TLS cipher selected",
                    "high" if "NULL" in selected_cipher or "EXPORT" in selected_cipher else "medium",
                    "high",
                    f"TLS ServerHello selected {selected_cipher}; offered cipher lists were not treated as selected",
                    "A weak cipher was parsed from the ServerHello selected-cipher field, not merely from a client's offered list.",
                    "Disable NULL, export, RC4, DES, and 3DES suites and require an approved modern TLS policy.",
                    dedup_suffix=selected_cipher,
                    reasons=["Weak cipher appeared in the selected ServerHello field"],
                )
            ]
        snmp_version = event.details.get("snmp_version")
        if event.application in {"snmp", "snmp-trap"} and snmp_version in {1, 2}:
            return [
                _finding(
                    event,
                    self.detector_id,
                    f"SNMPv{snmp_version} traffic observed",
                    "medium",
                    "high",
                    f"SNMP version {snmp_version} metadata observed; community material not retained",
                    "SNMPv1/v2c uses community strings without modern confidentiality.",
                    "Migrate to SNMPv3 authPriv and restrict management-plane access.",
                    dedup_suffix=f"snmpv{snmp_version}",
                    reasons=["Selected SNMP message version lacks modern protection"],
                )
            ]
        if event.application == "http" and event.payload_sample:
            first_line = payload_text(event.payload_sample[:160]).splitlines()[0] if event.payload_sample else ""
            clean_path = first_line.split("?", 1)[0]
            if re.search(r"(?i)\b(admin|login|signin|manage)\b", clean_path):
                return [
                    _finding(
                        event,
                        self.detector_id,
                        "Cleartext web administration surface observed in use",
                        "medium",
                        "medium",
                        "HTTP request path contained an administration/login marker; query and payload were not retained",
                        "A likely administration surface was accessed over HTTP. This does not prove it is reachable by other hosts.",
                        "Enable HTTPS, restrict the management plane, and disable cleartext redirects or listeners.",
                        dedup_suffix="http-admin",
                        reasons=["Administration path marker and cleartext HTTP were observed together"],
                    )
                ]
        return []


class LateralMovementDetector:
    detector_id = "passive.lateral_movement_heuristic"

    def _threshold(self, context: DetectorContext) -> int:
        base = context.settings.lateral_threshold
        if context.settings.profile == PassiveProfile.QUIET:
            return max(base + 2, math.ceil(base * 1.5))
        if context.settings.profile == PassiveProfile.STRICT:
            return max(2, math.floor(base * 0.75))
        return base

    def analyze(self, event: PacketEvent, context: DetectorContext) -> list[PassiveFinding]:
        if event.direction not in {Direction.INTERNAL_TO_INTERNAL, Direction.LOCAL_TO_INTERNAL, Direction.INTERNAL_TO_LOCAL}:
            return []
        if event.dst_port not in ADMIN_PORTS or not event.src_ip:
            return []
        summary = context.tracker.admin_summary(event.src_ip, event.timestamp, context.settings.lateral_window)
        destinations = summary["destinations"]
        protocols = summary["protocols"]
        ports = summary["ports"]
        threshold = self._threshold(context)
        findings: list[PassiveFinding] = []
        if len(destinations) >= threshold:
            severity = "high" if len(destinations) >= threshold * 2 else "medium"
            findings.append(
                _finding(
                    event,
                    "passive.horizontal_admin_sweep",
                    "Horizontal administrative-service fan-out observed",
                    severity,
                    "high",
                    f"Source contacted {len(destinations)} internal destinations across administrative ports in {context.settings.lateral_window}s",
                    "The pattern resembles horizontal administrative discovery or automation; it does not establish compromise or successful authentication.",
                    "Validate the source against approved management activity and review endpoint authentication and EDR logs.",
                    dedup_suffix="horizontal",
                    reasons=[f"Unique internal destinations met threshold {threshold}", "Administrative destination ports were observed"],
                    may_be_benign="Patch managers, inventory systems, and administrators can legitimately create this pattern.",
                    mitre=["T1021 Remote Services", "T1046 Network Service Discovery"],
                )
            )
        if len(protocols) >= 3 and len(destinations) >= max(2, threshold // 2):
            findings.append(
                _finding(
                    event,
                    "passive.multi_protocol_admin_recon",
                    "Multi-protocol administrative reconnaissance pattern",
                    "medium",
                    "medium",
                    f"Source used {len(protocols)} protocol labels and {len(ports)} administrative ports toward {len(destinations)} internal destinations",
                    "Use of several management protocols in a short interval can resemble reconnaissance, but normal administration can be similar.",
                    "Confirm the source is an approved management asset and compare with scheduled automation.",
                    dedup_suffix="multiprotocol",
                    reasons=["Multiple administrative protocols and destinations correlated in one window"],
                    may_be_benign="Authorized vulnerability scanners and management servers commonly match this heuristic.",
                    mitre=["T1046 Network Service Discovery"],
                )
            )
        roles = context.roles_for(event.src_ip)
        if roles.intersection({"iot", "smart-device", "printer", "camera", "media-device"}) and int(summary["observations"]) >= 2:
            findings.append(
                _finding(
                    event,
                    "passive.unexpected_device_admin_traffic",
                    "Smart or embedded device initiated administrative traffic",
                    "medium",
                    "medium",
                    f"A device categorized as {', '.join(sorted(roles))} initiated repeated {event.application} traffic to an administrative port",
                    "This is unusual for many embedded-device roles but may be a documented integration.",
                    "Confirm the device purpose, segment it from management networks, and review its configuration and firmware.",
                    dedup_suffix="unexpected-role",
                    reasons=["Source role is not normally expected to administer other devices", "Repeated activity reduced single-packet noise"],
                    may_be_benign="Some appliances legitimately manage peers or send telemetry to a controller.",
                )
            )
        fan_in_sources = context.tracker.fan_in(event.dst_ip, event.timestamp, context.settings.lateral_window)
        if len(fan_in_sources) >= context.settings.scan_threshold:
            findings.append(
                _finding(
                    event,
                    "passive.admin_fan_in",
                    "Administrative-service fan-in observed",
                    "medium",
                    "medium",
                    f"{len(fan_in_sources)} sources contacted one internal administrative endpoint in {context.settings.lateral_window}s",
                    "This can indicate a shared management service or coordinated access; it is not evidence of successful login.",
                    "Verify the destination is an intended jump host or management service and inspect authentication logs.",
                    dedup_suffix="fanin",
                    reasons=["Unique source count exceeded the configured scan threshold"],
                    may_be_benign="Central file, directory, remote-support, and management services naturally receive fan-in.",
                )
            )
        if int(summary["observations"]) >= context.settings.scan_threshold and (
            int(summary["resets"]) >= max(3, context.settings.scan_threshold // 3) or len(ports) >= 3
        ):
            findings.append(
                _finding(
                    event,
                    "passive.repeated_admin_channel_activity",
                    "Repeated administrative-channel activity observed",
                    "medium",
                    "medium",
                    f"{summary['observations']} administrative-channel packets with {summary['resets']} resets and {len(ports)} destination ports in the correlation window",
                    "Repeated connection-state activity can resemble authentication attempts, but packet metadata cannot establish that credentials were tried or accepted.",
                    "Review server authentication logs and endpoint process telemetry for the source and destination.",
                    dedup_suffix="repeated-admin",
                    reasons=["Repeated management-channel observations", "Reset/port diversity reduced routine single-session noise"],
                    may_be_benign="Remote administration tools, unstable links, monitoring, and service health checks can repeat connections.",
                    mitre=["T1021 Remote Services"],
                )
            )
        if len(destinations) >= threshold and len(protocols) >= 3:
            findings.append(
                _finding(
                    event,
                    "passive.correlated_lateral_pattern",
                    "Correlated lateral-movement-like pattern",
                    "high",
                    "high",
                    f"Horizontal fan-out and multi-protocol administration correlated for one source: {len(destinations)} destinations, {len(protocols)} protocols",
                    "Several independent metadata heuristics aligned in one time window. This strengthens the behavioral signal but still does not prove compromise or successful access.",
                    "Prioritize validation in EDR, identity, authentication, and change-management records.",
                    dedup_suffix="correlated",
                    reasons=["Horizontal threshold met", "Multi-protocol threshold met", "Independent heuristics correlated"],
                    may_be_benign="Approved scanners and orchestration systems can intentionally create the same combined pattern.",
                    mitre=["T1021 Remote Services", "T1046 Network Service Discovery"],
                )
            )
        return findings


class NetworkFanoutDetector:
    detector_id = "passive.network_fanout"

    def analyze(self, event: PacketEvent, context: DetectorContext) -> list[PassiveFinding]:
        if event.direction not in {Direction.INTERNAL_TO_INTERNAL, Direction.LOCAL_TO_INTERNAL} or not event.src_ip:
            return []
        recent = context.tracker.recent_for_source(event.src_ip, event.timestamp, context.settings.lateral_window)
        destinations = {item.destination_ip for item in recent if item.destination_ip}
        destination_ports = {item.destination_port for item in recent if item.destination_port is not None}
        syn_destinations = {
            item.destination_ip
            for item in recent
            if item.transport == "TCP" and "S" in item.tcp_flags.upper() and "A" not in item.tcp_flags.upper()
        }
        base = context.settings.scan_threshold
        threshold = math.ceil(base * 1.5) if context.settings.profile == PassiveProfile.QUIET else max(3, math.floor(base * 0.75)) if context.settings.profile == PassiveProfile.STRICT else base
        if len(destinations) >= threshold and len(syn_destinations) >= threshold:
            return [
                _finding(
                    event,
                    self.detector_id,
                    "High network fan-out with TCP SYN activity",
                    "medium",
                    "high",
                    f"Source sent TCP SYN traffic toward {len(syn_destinations)} destinations and {len(destination_ports)} ports in {context.settings.lateral_window}s",
                    "This resembles host discovery or scanning but can also be approved monitoring or inventory activity.",
                    "Confirm the source and time window against authorized scanning, management, and security tooling.",
                    dedup_suffix="syn-fanout",
                    reasons=[f"SYN destination count met profile threshold {threshold}"],
                    may_be_benign="Approved asset inventory, vulnerability assessment, and monitoring commonly fan out.",
                    mitre=["T1046 Network Service Discovery"],
                )
            ]
        if len(destination_ports) >= threshold and len(destinations) <= 2:
            return [
                _finding(
                    event,
                    "passive.vertical_port_sweep",
                    "Many destination ports contacted on a small host set",
                    "medium",
                    "medium",
                    f"Source contacted {len(destination_ports)} destination ports across {len(destinations)} destination(s) in {context.settings.lateral_window}s",
                    "The metadata resembles a vertical service scan. Connection success and intent are unknown.",
                    "Validate against approved scanning and inspect endpoint process telemetry if unexpected.",
                    dedup_suffix="port-sweep",
                    reasons=[f"Destination-port diversity met profile threshold {threshold}"],
                    may_be_benign="Service inventory and troubleshooting can intentionally test many ports.",
                    mitre=["T1046 Network Service Discovery"],
                )
            ]
        return []


class ARPAnomalyDetector:
    detector_id = "passive.arp_anomaly"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ip_macs: dict[str, set[str]] = defaultdict(set)
        self._mac_ips: dict[str, set[str]] = defaultdict(set)
        self._requests: dict[tuple[str, str], float] = {}
        self._reply_times: dict[str, deque[float]] = defaultdict(deque)

    def analyze(self, event: PacketEvent, context: DetectorContext) -> list[PassiveFinding]:
        if event.transport != "ARP" or not event.src_ip or not event.src_mac:
            return []
        findings: list[PassiveFinding] = []
        operation = int(event.details.get("arp_operation", 0))
        with self._lock:
            stale_request_cutoff = event.timestamp - 30.0
            self._requests = {key: seen for key, seen in self._requests.items() if seen >= stale_request_cutoff}
            state_limit = max(100, context.settings.max_flows)
            for mapping in (self._ip_macs, self._mac_ips, self._reply_times):
                while len(mapping) >= state_limit and event.src_ip not in mapping and event.src_mac not in mapping:
                    mapping.pop(next(iter(mapping)))
            if operation == 1:
                while len(self._requests) >= state_limit:
                    self._requests.pop(next(iter(self._requests)))
                self._requests[(event.src_ip, event.dst_ip)] = event.timestamp
                return []
            if operation != 2:
                return []
            previous_macs = set(self._ip_macs[event.src_ip])
            previous_ips = set(self._mac_ips[event.src_mac])
            self._ip_macs[event.src_ip].add(event.src_mac)
            self._mac_ips[event.src_mac].add(event.src_ip)
            reply_times = self._reply_times[event.src_mac]
            reply_times.append(event.timestamp)
            cutoff = event.timestamp - 10.0
            while reply_times and reply_times[0] < cutoff:
                reply_times.popleft()
            request_time = self._requests.get((event.dst_ip, event.src_ip))
            unsolicited = request_time is None or request_time < event.timestamp - 5.0

        known_gateway_mismatch = bool(
            event.src_ip == context.settings.gateway_ip
            and context.settings.gateway_mac
            and event.src_mac.lower() != context.settings.gateway_mac.lower()
        )
        if (previous_macs and event.src_mac not in previous_macs) or known_gateway_mismatch:
            is_gateway = event.src_ip == context.settings.gateway_ip
            findings.append(
                _finding(
                    event,
                    "passive.gateway_mac_change" if is_gateway else "passive.ip_mac_mapping_change",
                    "Gateway MAC mapping changed" if is_gateway else "IP address observed with multiple MAC addresses",
                    "high" if is_gateway else "medium",
                    "high",
                    f"{event.src_ip} did not match its prior/configured MAC evidence ({len(previous_macs) or 1} mapping); current mapping is {event.src_mac}",
                    "A passive ARP mapping change can indicate failover, virtualization, address reuse, or spoofing. LANRecon does not claim an ARP attack.",
                    "Confirm the mapping against switch, DHCP, virtualization, and gateway records before responding.",
                    dedup_suffix=event.src_ip,
                    reasons=["An established IP-to-MAC observation changed", "Gateway identity changed" if is_gateway else "Duplicate-IP conditions are possible"],
                    may_be_benign="HA gateways, virtual machines, DHCP reuse, and NIC replacement can legitimately change mappings.",
                    mitre=["T1557.002 ARP Cache Poisoning"],
                )
            )
        if len(previous_ips) >= 4 and event.src_ip not in previous_ips:
            findings.append(
                _finding(
                    event,
                    "passive.mac_many_ips",
                    "One MAC address announced many IP addresses",
                    "low",
                    "medium",
                    f"MAC {event.src_mac} has announced {len(previous_ips) + 1} IP addresses during this observation",
                    "Routers, proxies, hypervisors, and ARP manipulation can all produce this pattern.",
                    "Compare the MAC with network infrastructure inventory and inspect switch port ownership.",
                    dedup_suffix=event.src_mac,
                    reasons=["One link-layer source announced multiple protocol addresses"],
                    may_be_benign="Routers, proxy ARP, clusters, and virtualization hosts commonly map many IPs.",
                )
            )
        rate_threshold = 60 if context.settings.profile == PassiveProfile.QUIET else 40 if context.settings.profile == PassiveProfile.BALANCED else 25
        if len(reply_times) >= rate_threshold:
            findings.append(
                _finding(
                    event,
                    "passive.arp_reply_rate",
                    "High ARP reply rate observed",
                    "medium",
                    "medium",
                    f"MAC {event.src_mac} emitted at least {len(reply_times)} ARP replies in 10 seconds",
                    "A high ARP reply rate can indicate address churn, a gateway event, inventory software, or manipulation.",
                    "Inspect switch and DHCP logs, validate the source MAC, and compare with planned network activity.",
                    dedup_suffix=event.src_mac,
                    reasons=["Reply rate exceeded the passive profile threshold"],
                    may_be_benign="Gateway failover and legitimate network discovery can cause short bursts.",
                )
            )
        if unsolicited and context.settings.profile == PassiveProfile.STRICT:
            findings.append(
                _finding(
                    event,
                    "passive.unsolicited_arp_reply",
                    "Unsolicited ARP reply observed",
                    "info",
                    "low",
                    f"ARP reply from {event.src_ip}/{event.src_mac} had no matching request in the recent local observation window",
                    "Unsolicited replies are common for gratuitous ARP and are not inherently malicious.",
                    "Review only if this coincides with mapping changes or connectivity anomalies.",
                    dedup_suffix=event.src_mac,
                    reasons=["No matching request was visible in the bounded capture window"],
                    may_be_benign="Gratuitous ARP is normal during startup, failover, and address defense.",
                )
            )
        return findings


class DNSBehaviorDetector:
    detector_id = "passive.dns_behavior"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._queries: dict[str, deque[tuple[float, str, int]]] = defaultdict(lambda: deque(maxlen=2_000))
        self._failures: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=2_000))

    @staticmethod
    def _entropy(label: str) -> float:
        if not label:
            return 0.0
        counts = {char: label.count(char) for char in set(label)}
        length = len(label)
        return -sum((count / length) * math.log2(count / length) for count in counts.values())

    def analyze(self, event: PacketEvent, context: DetectorContext) -> list[PassiveFinding]:
        findings: list[PassiveFinding] = []
        if event.application in {"llmnr", "nbns"}:
            return []
        if event.application != "dns":
            return findings
        name = str(event.details.get("dns_query", ""))
        rcode = int(event.details.get("dns_rcode", 0) or 0)
        if name and not event.details.get("dns_response"):
            with self._lock:
                while len(self._queries) >= max(100, context.settings.max_flows) and event.src_ip not in self._queries:
                    self._queries.pop(next(iter(self._queries)))
                bucket = self._queries[event.src_ip]
                name_fingerprint = hashlib.sha256(name.lower().encode("utf-8", errors="ignore")).hexdigest()[:16]
                bucket.append((event.timestamp, name_fingerprint, rcode))
                cutoff = event.timestamp - 120.0
                recent = [item for item in bucket if item[0] >= cutoff]
            unique = {item[1] for item in recent}
            first_label = name.split(".", 1)[0]
            entropy = self._entropy(first_label.lower())
            long_or_entropy = len(first_label) >= 45 or (len(first_label) >= 24 and entropy >= 4.2)
            threshold = 80 if context.settings.profile == PassiveProfile.QUIET else 50 if context.settings.profile == PassiveProfile.BALANCED else 30
            if long_or_entropy and len(unique) >= threshold:
                findings.append(
                    _finding(
                        event,
                        "passive.dns_tunneling_like_pattern",
                        "DNS tunneling-like query pattern observed",
                        "medium",
                        "medium",
                        f"{len(unique)} unique queries in 120s included a long/high-entropy label; example={masked_dns_name(name)}",
                        "The metadata resembles encoded or algorithmic DNS activity, but does not prove tunneling or exfiltration.",
                        "Compare with endpoint processes, DNS resolver logs, and approved security or CDN software.",
                        dedup_suffix="entropy",
                        reasons=["High unique-query count", "Long or high-entropy first label"],
                        may_be_benign="CDNs, telemetry, endpoint security, and service discovery can generate similar names.",
                        mitre=["T1071.004 DNS"],
                    )
                )
        if event.details.get("dns_response") and rcode in {2, 3, 5}:
            client = event.dst_ip
            with self._lock:
                while len(self._failures) >= max(100, context.settings.max_flows) and client not in self._failures:
                    self._failures.pop(next(iter(self._failures)))
                failures = self._failures[client]
                failures.append(event.timestamp)
                cutoff = event.timestamp - 120.0
                while failures and failures[0] < cutoff:
                    failures.popleft()
                failure_count = len(failures)
            failure_threshold = 80 if context.settings.profile == PassiveProfile.QUIET else 50 if context.settings.profile == PassiveProfile.BALANCED else 25
            if failure_count >= failure_threshold:
                findings.append(
                    _finding(
                        event,
                        "passive.dns_failure_rate",
                        "High DNS failure response rate",
                        "low",
                        "high",
                        f"Client {client} received {failure_count} DNS failure responses in 120 seconds; query names omitted",
                        "Frequent NXDOMAIN, SERVFAIL, or REFUSED responses can reflect configuration errors, discovery, or algorithmic name generation.",
                        "Review resolver logs and the client's requesting processes before drawing a security conclusion.",
                        dedup_suffix=client,
                        reasons=["DNS failure count exceeded the passive profile threshold"],
                        may_be_benign="Search suffix expansion, offline services, and software telemetry can generate failures.",
                    )
                )
        if (
            not event.details.get("dns_response")
            and event.direction == Direction.INTERNAL_TO_EXTERNAL
            and event.dst_ip not in context.settings.trusted_dns_servers
        ):
            findings.append(
                _finding(
                    event,
                    "passive.external_dns_resolver",
                    "Internal asset used an external DNS resolver",
                    "low",
                    "high",
                    f"DNS request observed from {event.src_ip} to non-authorized-scope resolver {event.dst_ip}; query value omitted",
                    "Direct external DNS can bypass internal logging or policy, though it may be expected for this asset.",
                    "Route DNS through approved resolvers or add this destination to trusted_dns_servers when authorized.",
                    dedup_suffix=event.dst_ip,
                    reasons=["DNS destination is outside the selected authorized CIDR and not trusted"],
                    may_be_benign="Guest networks and explicitly configured public resolvers may be approved.",
                )
            )
        return findings


class DiscoveryNoiseDetector:
    detector_id = "passive.discovery_activity"

    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def analyze(self, event: PacketEvent, context: DetectorContext) -> list[PassiveFinding]:
        if event.application not in {"mdns", "llmnr", "nbns", "ssdp", "ws-discovery"}:
            return []
        if context.settings.profile == PassiveProfile.QUIET:
            return []
        with self._lock:
            while len(self._events) >= max(100, context.settings.max_flows) and event.src_ip not in self._events:
                self._events.pop(next(iter(self._events)))
            times = self._events[event.src_ip]
            times.append(event.timestamp)
            cutoff = event.timestamp - 60.0
            while times and times[0] < cutoff:
                times.popleft()
            count = len(times)
        threshold = 250 if context.settings.profile == PassiveProfile.BALANCED else 120
        if count < threshold:
            return []
        return [
            _finding(
                event,
                self.detector_id,
                "High local discovery traffic volume",
                "low",
                "medium",
                f"{count} {event.application} discovery packets observed from one source in 60 seconds",
                "The source generated more discovery traffic than the selected profile normally expects.",
                "Check for a discovery loop, noisy application, or unauthorized inventory process.",
                dedup_suffix=event.application,
                reasons=["Discovery packet rate exceeded profile threshold"],
                may_be_benign="Device startup, casting, conferencing, and inventory tools can generate bursts.",
            )
        ]


class UDPContextDetector:
    detector_id = "passive.udp_context"

    _iot_markers = ("_hap.", "_googlecast.", "_airplay.", "_ipp.", "_printer.", "_mqtt.", "camera", "thermostat")

    def analyze(self, event: PacketEvent, context: DetectorContext) -> list[PassiveFinding]:
        if event.application == "syslog" and event.direction == Direction.INTERNAL_TO_EXTERNAL:
            return [
                _finding(
                    event,
                    "passive.external_syslog_destination",
                    "Internal asset sent syslog traffic outside the authorized CIDR",
                    "low",
                    "high",
                    f"UDP syslog metadata observed from {event.src_ip} to external destination {event.dst_ip}; message content not retained",
                    "External log collection may be approved, but an unexpected destination can expose operational metadata.",
                    "Confirm the destination against the approved logging architecture and require protected transport where possible.",
                    dedup_suffix=event.dst_ip,
                    reasons=["Syslog destination was outside the selected internal scope"],
                    may_be_benign="Managed logging and SIEM services may intentionally receive external syslog traffic.",
                )
            ]
        if event.application in {"mdns", "ssdp", "ws-discovery"}:
            dns_name = str(event.details.get("dns_query", "")).lower()
            sample = payload_text(event.payload_sample[:256]).lower() if event.payload_sample else ""
            if any(marker in dns_name or marker in sample for marker in self._iot_markers):
                context.add_role(event.src_ip, "smart-device")
                finding = _finding(
                        event,
                        "passive.iot_discovery_identity",
                        "Smart-device discovery identity observed",
                        "info",
                        "medium",
                        f"{event.application} carried a smart-device/service discovery marker; name={masked_dns_name(dns_name) if dns_name else 'omitted'}",
                        "Discovery metadata can help categorize an asset, but a service marker is not a definitive operating-system fingerprint.",
                        "Keep smart devices inventoried, updated, and segmented according to their required communication paths.",
                        dedup_suffix=event.application,
                        reasons=["Known smart-device service-discovery marker observed"],
                        may_be_benign="Normal casting, printing, home automation, and media discovery generates these markers.",
                    )
                finding.asset_roles = ["smart-device"]
                return [finding]
        return []


def default_detectors(settings: PassiveSettings) -> list[PassiveDetector]:
    detectors: list[PassiveDetector] = [
        CredentialExposureDetector(),
        WeakProtocolDetector(),
        LateralMovementDetector(),
        NetworkFanoutDetector(),
        ARPAnomalyDetector(),
        DNSBehaviorDetector(),
        DiscoveryNoiseDetector(),
        UDPContextDetector(),
    ]
    detectors.extend(factory() for factory in _REGISTERED_DETECTORS)
    return [detector for detector in detectors if detector.detector_id not in settings.ignored_detectors]


def apply_trust_policy(finding: PassiveFinding, settings: PassiveSettings) -> PassiveFinding:
    behavior_detectors = {
        "passive.horizontal_admin_sweep",
        "passive.multi_protocol_admin_recon",
        "passive.repeated_admin_channel_activity",
        "passive.correlated_lateral_pattern",
        "passive.admin_fan_in",
        "passive.network_fanout",
        "passive.vertical_port_sweep",
    }
    if finding.source_ip in settings.trusted_management_hosts and finding.id in behavior_detectors and finding.severity != "critical":
        finding.severity = _downgrade(finding.severity)
        finding.severity_reasons.append("Severity reduced because the source is a configured trusted management host")
    return finding
