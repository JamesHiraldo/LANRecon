import platform
import re
import subprocess
from typing import List

import psutil

from .models import LocalSecurityProfile, RiskFinding


def _run(command: List[str], timeout: int = 8) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        return (result.stdout or "") + (result.stderr or "")
    except Exception:
        return ""


def inspect_local_security() -> LocalSecurityProfile:
    system = platform.system().lower()
    details: List[str] = []
    rule_summary = {}
    state = "unknown"
    product = "unknown"
    if system == "windows":
        product = f"Windows Defender Firewall ({platform.system()} {platform.release()})"
        output = _run(["netsh", "advfirewall", "show", "allprofiles", "state"])
        profile_states = re.findall(r"State\s+(ON|OFF)", output, flags=re.I)
        details = [f"profile {index + 1}: {value.upper()}" for index, value in enumerate(profile_states)]
        if profile_states:
            state = "enabled" if all(value.upper() == "ON" for value in profile_states) else "partially-disabled"
        rules_output = _run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"])
        blocks = re.split(r"(?:\r?\n){2,}", rules_output)
        rule_blocks = [block for block in blocks if re.search(r"^Rule Name\s*:", block, flags=re.I | re.M)]
        enabled = [block for block in rule_blocks if re.search(r"^Enabled\s*:\s*Yes", block, flags=re.I | re.M)]
        rule_summary = {
            "total_rules": len(rule_blocks),
            "enabled_rules": len(enabled),
            "enabled_inbound_allow_rules": sum(
                bool(re.search(r"^Direction\s*:\s*In", block, flags=re.I | re.M))
                and bool(re.search(r"^Action\s*:\s*Allow", block, flags=re.I | re.M))
                for block in enabled
            ),
            "enabled_inbound_block_rules": sum(
                bool(re.search(r"^Direction\s*:\s*In", block, flags=re.I | re.M))
                and bool(re.search(r"^Action\s*:\s*Block", block, flags=re.I | re.M))
                for block in enabled
            ),
        }
    elif system == "darwin":
        product = "macOS Application Firewall"
        output = _run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        details = [line.strip() for line in output.splitlines() if line.strip()][:5]
        if "enabled" in output.lower():
            state = "enabled"
        elif "disabled" in output.lower():
            state = "disabled"
    else:
        product = "UFW/firewalld"
        output = _run(["ufw", "status"])
        if not output:
            output = _run(["firewall-cmd", "--state"])
        details = [line.strip() for line in output.splitlines() if line.strip()][:10]
        if any(token in output.lower() for token in ("status: active", "running")):
            state = "enabled"
        elif any(token in output.lower() for token in ("status: inactive", "not running")):
            state = "disabled"

    listening: List[int] = []
    try:
        for connection in psutil.net_connections(kind="tcp"):
            if connection.status == psutil.CONN_LISTEN and connection.laddr:
                listening.append(int(connection.laddr.port))
    except (psutil.AccessDenied, OSError):
        pass
    return LocalSecurityProfile(
        firewall_state=state,
        firewall_product=product,
        firewall_details=details,
        firewall_rule_summary=rule_summary,
        listening_tcp_ports=sorted(set(listening)),
    )


def local_security_risks(ip: str, posture: LocalSecurityProfile) -> List[RiskFinding]:
    if posture.firewall_state in {"disabled", "partially-disabled"}:
        return [RiskFinding(
            severity="high" if posture.firewall_state == "disabled" else "medium",
            category="Local Firewall",
            finding=f"Local firewall state is {posture.firewall_state}.",
            evidence="; ".join(posture.firewall_details) or "Operating-system firewall status command",
            recommendation="Enable the host firewall on every profile and allow only required inbound services.",
        )]
    return []
