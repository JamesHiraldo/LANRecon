from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class AssessmentState(str, Enum):
    DISABLED = "DISABLED"
    PREFLIGHT = "PREFLIGHT"
    AWAITING_AUTHORIZATION = "AWAITING_AUTHORIZATION"
    READY = "READY"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    RESTORING = "RESTORING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    RESTORATION_FAILED = "RESTORATION_FAILED"


_ALLOWED_TRANSITIONS: dict[AssessmentState, set[AssessmentState]] = {
    AssessmentState.DISABLED: {AssessmentState.PREFLIGHT, AssessmentState.RESTORING},
    AssessmentState.PREFLIGHT: {AssessmentState.AWAITING_AUTHORIZATION, AssessmentState.FAILED},
    AssessmentState.AWAITING_AUTHORIZATION: {AssessmentState.READY, AssessmentState.FAILED},
    AssessmentState.READY: {AssessmentState.RUNNING, AssessmentState.COMPLETED, AssessmentState.FAILED},
    AssessmentState.RUNNING: {AssessmentState.STOPPING, AssessmentState.RESTORING, AssessmentState.FAILED},
    AssessmentState.STOPPING: {AssessmentState.RESTORING, AssessmentState.FAILED},
    AssessmentState.RESTORING: {
        AssessmentState.COMPLETED,
        AssessmentState.RESTORATION_FAILED,
        AssessmentState.FAILED,
    },
    AssessmentState.FAILED: {AssessmentState.RESTORING, AssessmentState.RESTORATION_FAILED},
    AssessmentState.COMPLETED: set(),
    AssessmentState.RESTORATION_FAILED: set(),
}


@dataclass(slots=True)
class AssessmentLifecycle:
    state: AssessmentState = AssessmentState.DISABLED
    history: list[str] = field(default_factory=lambda: [AssessmentState.DISABLED.value])

    def transition(self, next_state: AssessmentState) -> None:
        if next_state == self.state:
            return
        if next_state not in _ALLOWED_TRANSITIONS[self.state]:
            raise RuntimeError(f"invalid ARP assessment transition: {self.state.value} -> {next_state.value}")
        self.state = next_state
        self.history.append(next_state.value)


@dataclass(slots=True)
class ARPAssessmentRequest:
    tool_provider: str
    tool_path: str
    target_ip: str
    gateway_ip: str
    interface: str
    duration_seconds: int
    authorization_reference: str
    acknowledge_disruption: bool = False
    acknowledge_sensitive_data: bool = False
    dry_run: bool = False
    capture_enabled: bool = False
    capture_filter: str = "arp or ip or ip6"
    capture_promiscuous: bool = False
    pcap_path: str | None = None
    payload_storage_enabled: bool = False


@dataclass(slots=True)
class ARPInterface:
    name: str
    tool_name: str
    ipv4_address: str
    netmask: str
    mac_address: str = "unknown"
    is_up: bool = True


@dataclass(slots=True)
class ARPPreflightResult:
    request: ARPAssessmentRequest
    interface: ARPInterface
    local_network: str
    target_mac: str
    gateway_mac: str
    tool_sha256: str
    tool_version: str
    tool_architecture: str
    process_architecture: str
    platform_name: str
    capture_backend: str
    capture_driver_available: bool
    os_ip_forwarding_enabled: bool | None
    forwarding_required: bool = False
    warnings: list[str] = field(default_factory=list)

    def safe_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform_name,
            "tool_provider": self.request.tool_provider,
            "tool_path": self.request.tool_path,
            "tool_sha256": self.tool_sha256,
            "tool_version": self.tool_version,
            "tool_architecture": self.tool_architecture,
            "process_architecture": self.process_architecture,
            "interface": self.interface.name,
            "tool_interface": self.interface.tool_name,
            "local_interface_address": self.interface.ipv4_address,
            "local_network": self.local_network,
            "target_ip": self.request.target_ip,
            "gateway_ip": self.request.gateway_ip,
            "target_mac": self.target_mac,
            "gateway_mac": self.gateway_mac,
            "requested_duration_seconds": self.request.duration_seconds,
            "capture_configuration": {
                "enabled": self.request.capture_enabled,
                "pcap_path": self.request.pcap_path or "none",
                "filter": self.request.capture_filter,
                "promiscuous": self.request.capture_promiscuous,
                "privacy_profile": "strict" if self.request.capture_enabled else "not applicable",
                "raw_payload_report_storage": False,
                "credential_extraction": False,
            },
            "restoration_plan": (
                "Send the platform's graceful interrupt to the supervised utility, wait for its documented corrective ARP sequence, "
                "then compare the local neighbor cache with the recorded mappings. Remote cache recovery cannot be guaranteed."
            ),
            "authorization_reference": self.request.authorization_reference,
            "expected_process_behavior": (
                "One foreground child process, structured argv, no shell, hard timeout, no background persistence."
            ),
            "capture_backend": self.capture_backend,
            "capture_driver_available": self.capture_driver_available,
            "os_ip_forwarding_enabled": self.os_ip_forwarding_enabled,
            "forwarding_required": self.forwarding_required,
            "warnings": list(self.warnings),
        }


@dataclass(slots=True)
class RestorationResult:
    status: str
    detail: str
    target_mapping_observed: bool = False
    gateway_mapping_observed: bool = False
    tool_reported_unspoofing: bool = False


@dataclass(slots=True)
class ProcessResult:
    termination_reason: str
    return_code: int | None
    stdout: str = ""
    stderr: str = ""
    graceful_stop_requested: bool = False
    forced_termination: bool = False


@dataclass(slots=True)
class ARPAssessmentAudit:
    feature: str = "authorized_arp_assessment"
    authorization_confirmed: bool = False
    authorization_reference: str = ""
    interface: str = ""
    target_ip: str = ""
    gateway_ip: str = ""
    requested_duration_seconds: int = 0
    started_at: str = ""
    ended_at: str = ""
    termination_reason: str = "not_started"
    restoration_status: str = "not_required"
    platform: str = ""
    tool_provider: str = ""
    tool_path: str = ""
    tool_sha256: str = ""
    pcap_saved: bool = False
    payload_storage_enabled: bool = False
    state_history: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
