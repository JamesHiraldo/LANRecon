from typing import Callable, Dict, Iterable, List

from ..models import HostResult, NetworkProfile, RiskFinding

Plugin = Callable[[HostResult, NetworkProfile], Iterable[RiskFinding]]


def lotl_management_surface(host: HostResult, profile: NetworkProfile) -> List[RiskFinding]:
    """Flag admin protocols often abused during lateral movement if controls are weak."""
    findings: List[RiskFinding] = []
    risky = {
        22: ("info", "SSH administrative access exposed"),
        445: ("medium", "SMB administrative/file-sharing surface exposed"),
        3389: ("high", "RDP remote desktop surface exposed"),
        5985: ("medium", "WinRM HTTP PowerShell remoting surface exposed"),
        5986: ("medium", "WinRM HTTPS PowerShell remoting surface exposed"),
        5900: ("high", "VNC remote desktop surface exposed"),
    }
    for port, (sev, title) in risky.items():
        if port in host.open_ports:
            findings.append(RiskFinding(
                severity=sev,
                category="Living-off-the-Land Risk Indicator",
                finding=title,
                evidence=f"{host.ip}:{port} is reachable from this LAN scan.",
                recommendation=(
                    "Confirm business need, restrict to management subnets, require strong auth/MFA where possible, "
                    "and enable logging for remote administration activity."
                ),
            ))
    return findings


def dangerous_combinations(host: HostResult, profile: NetworkProfile) -> List[RiskFinding]:
    findings: List[RiskFinding] = []
    ports = set(host.open_ports)
    if {445, 5985}.issubset(ports) or {445, 5986}.issubset(ports):
        findings.append(RiskFinding(
            severity="high",
            category="Lateral Movement Exposure",
            finding="SMB and WinRM are both reachable on the same host.",
            evidence=f"{host.ip} exposes SMB and WinRM from this LAN vantage point.",
            recommendation="Restrict administrative protocols, disable unneeded services, and monitor for remote command execution patterns.",
        ))
    if {445, 3389}.issubset(ports):
        findings.append(RiskFinding(
            severity="high",
            category="Lateral Movement Exposure",
            finding="SMB and RDP are both reachable on the same host.",
            evidence=f"{host.ip} exposes SMB and RDP from this LAN vantage point.",
            recommendation="Require MFA/VPN/jump-host access for RDP and limit SMB to trusted systems only.",
        ))
    return findings


def builtin_plugins() -> Dict[str, Plugin]:
    return {
        "lotl_management_surface": lotl_management_surface,
        "dangerous_combinations": dangerous_combinations,
    }
