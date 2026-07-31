from typing import Dict, List

from .models import HostResult, NetworkProfile, RiskFinding, ShareFinding, TopologyLink

PORT_RISKS = {
    21: ("medium", "Insecure Service", "FTP exposed", "Prefer SFTP/SSH or restrict FTP to trusted hosts."),
    23: ("high", "Insecure Service", "Telnet exposed", "Disable Telnet and use SSH with strong authentication."),
    25: ("info", "Mail Service Exposure", "SMTP exposed", "Confirm the mail service is intentional and restrict relay/access appropriately."),
    53: ("info", "DNS Service Exposure", "DNS service reachable", "Allow queries only from intended clients and disable recursion for untrusted networks."),
    110: ("medium", "Cleartext Protocol", "POP3 exposed without implicit TLS", "Prefer POP3S or STARTTLS and disable cleartext authentication."),
    111: ("medium", "RPC/NFS Exposure", "RPC port mapper exposed", "Restrict RPC services to trusted systems and remove unused registrations."),
    135: ("medium", "Windows Exposure", "MSRPC exposed", "Restrict to trusted LAN segments; do not expose beyond required hosts."),
    139: ("medium", "Windows Exposure", "NetBIOS exposed", "Disable legacy NetBIOS where possible or restrict with firewall rules."),
    143: ("medium", "Cleartext Protocol", "IMAP exposed without implicit TLS", "Prefer IMAPS or STARTTLS and disable cleartext authentication."),
    389: ("medium", "Directory Service Exposure", "LDAP exposed without implicit TLS", "Require LDAP signing/channel binding or use LDAPS where appropriate."),
    445: ("medium", "Windows/SMB Exposure", "SMB exposed", "Restrict SMB, disable SMBv1, require signing where appropriate."),
    3389: ("high", "Remote Access", "RDP exposed", "Restrict RDP, use VPN/MFA/jump host, and enable Network Level Authentication."),
    5900: ("high", "Remote Access", "VNC exposed", "Restrict VNC, require strong auth, or remove if unnecessary."),
    5985: ("medium", "Living-off-the-Land Exposure", "WinRM over HTTP exposed", "Restrict WinRM to admin hosts, prefer HTTPS, log PowerShell remoting."),
    5986: ("medium", "Living-off-the-Land Exposure", "WinRM over HTTPS exposed", "Restrict WinRM to admin hosts and monitor PowerShell remoting."),
    2375: ("critical", "Container Exposure", "Docker API without TLS commonly exposed on this port", "Disable unauthenticated Docker API; bind locally or require TLS."),
    6379: ("high", "Data Service Exposure", "Redis exposed", "Bind to localhost/trusted hosts and require authentication where supported."),
    11211: ("high", "Data Service Exposure", "Memcached exposed", "Bind to localhost/trusted hosts; block from untrusted networks."),
    27017: ("high", "Data Service Exposure", "MongoDB exposed", "Require authentication and bind to trusted interfaces only."),
    9200: ("high", "Data Service Exposure", "Elasticsearch exposed", "Restrict access and require authentication/TLS."),
    1883: ("medium", "IoT/MQTT Exposure", "MQTT exposed", "Require authentication and restrict broker access."),
    2049: ("medium", "File Service Exposure", "NFS exposed", "Restrict exports by host, use least privilege, and avoid insecure export options."),
    3306: ("medium", "Database Exposure", "MySQL reachable from the LAN", "Restrict database listeners to required application hosts and require TLS/authentication."),
    5432: ("medium", "Database Exposure", "PostgreSQL reachable from the LAN", "Restrict pg_hba.conf and network firewall rules to required application hosts."),
}

LOTL_INDICATORS = {
    445: "SMB can be abused for lateral movement if shares/credentials are weak.",
    135: "RPC can support remote administration paths when permissions are weak.",
    3389: "RDP is a common lateral movement target.",
    5985: "WinRM enables PowerShell Remoting and should be tightly controlled.",
    5986: "WinRM over HTTPS enables PowerShell Remoting and should be tightly controlled.",
    22: "SSH is legitimate admin access but can become a pivot path if keys/passwords are weak.",
    5900: "VNC is legitimate remote access but risky if broadly reachable.",
}


def assess_port_risks(ip: str, open_ports: Dict[int, str]) -> List[RiskFinding]:
    risks: List[RiskFinding] = []
    for port, service in open_ports.items():
        if port in PORT_RISKS:
            sev, cat, finding, rec = PORT_RISKS[port]
            risks.append(RiskFinding(
                severity=sev,
                category=cat,
                finding=finding,
                evidence=f"{ip}:{port} open, service hint: {service}",
                recommendation=rec,
            ))
        if port in LOTL_INDICATORS:
            risks.append(RiskFinding(
                severity="info" if port in {22} else "medium",
                category="Living-off-the-Land Risk Indicator",
                finding=LOTL_INDICATORS[port],
                evidence=f"{ip}:{port} open",
                recommendation="Verify business need, restrict source IPs, require MFA/strong auth, and enable logging/alerting."
            ))
    if 445 in open_ports and 5985 in open_ports:
        risks.append(RiskFinding(
            severity="high",
            category="Lateral Movement Exposure",
            finding="SMB and WinRM are both exposed on this host.",
            evidence=f"{ip}:445 and {ip}:5985 open",
            recommendation="Limit administrative protocols to management subnets and monitor for remote command execution patterns."
        ))
    return risks


def deduplicate_risks(risks: List[RiskFinding]) -> List[RiskFinding]:
    unique = {}
    for risk in risks:
        key = (risk.category.lower(), risk.finding.lower(), risk.evidence.lower())
        unique[key] = risk
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(unique.values(), key=lambda risk: (order.get(risk.severity, 9), risk.category, risk.finding))


def assess_share_risks(ip: str, shares: List[ShareFinding]) -> List[RiskFinding]:
    findings: List[RiskFinding] = []
    for share in shares:
        anonymous = share.anonymous_access.upper()
        if "WRITE" in anonymous:
            findings.append(RiskFinding(
                severity="critical",
                category="Anonymous File Share",
                finding=f"{share.protocol} share '{share.name}' permits anonymous write access.",
                evidence=f"{ip} {share.evidence}; anonymous access={share.anonymous_access}",
                recommendation="Remove anonymous write access immediately and restrict the share to authenticated, least-privilege users.",
            ))
        elif "READ" in anonymous:
            findings.append(RiskFinding(
                severity="high",
                category="Anonymous File Share",
                finding=f"{share.protocol} share '{share.name}' permits anonymous read access.",
                evidence=f"{ip} {share.evidence}; anonymous access={share.anonymous_access}",
                recommendation="Require authentication and review the share for sensitive or unnecessary data exposure.",
            ))
        if share.protocol == "NFS" and share.allowed_clients.strip() in {"*", "(everyone)", "0.0.0.0/0"}:
            findings.append(RiskFinding(
                severity="high",
                category="NFS Export Exposure",
                finding=f"NFS export '{share.name}' appears available to all clients.",
                evidence=f"{ip} allowed clients: {share.allowed_clients}",
                recommendation="Restrict the export to required client addresses and verify root-squash and write permissions.",
            ))
    return deduplicate_risks(findings)


def assess_network_risks(hosts: List[HostResult], profile: NetworkProfile, links: List[TopologyLink]) -> List[RiskFinding]:
    """Assess network-level exposure without claiming unobservable physical topology."""
    findings: List[RiskFinding] = []
    management_ports = {22, 135, 139, 445, 3389, 5900, 5985, 5986}
    exposed = [(host.ip, sorted(management_ports.intersection(host.open_ports))) for host in hosts]
    exposed = [(ip, ports) for ip, ports in exposed if ports and ip != profile.local_ip]
    if exposed:
        evidence = "; ".join(f"{ip}: {','.join(map(str, ports))}" for ip, ports in exposed[:12])
        findings.append(RiskFinding(
            severity="high" if any(set(ports) & {3389, 5900} for _, ports in exposed) else "medium",
            category="Network Topology / Segmentation",
            finding="Remote administration services are laterally reachable from this LAN vantage point.",
            evidence=evidence,
            recommendation="Place administrative services behind a management VLAN, jump host, VPN, or source-address firewall policy.",
            confidence="high",
        ))
    inferred = sum(link.confidence == "low" for link in links)
    if inferred:
        findings.append(RiskFinding(
            severity="info",
            category="Topology Visibility",
            finding=f"{inferred} topology relationship(s) are inferred rather than observed.",
            evidence="Endpoint discovery cannot observe switch ports, VLAN trunks, or controller relationships.",
            recommendation="For exact physical topology, integrate authenticated read-only LLDP/SNMP or network-controller inventory.",
            confidence="high",
        ))
    shared_hosts = [(host.ip, len(host.shares)) for host in hosts if host.shares]
    if shared_hosts:
        findings.append(RiskFinding(
            severity="medium",
            category="Network File-Sharing Surface",
            finding="File shares are reachable from this LAN vantage point.",
            evidence="; ".join(f"{ip}: {count} share(s)" for ip, count in shared_hosts),
            recommendation="Segment file servers, restrict SMB/NFS at host and network firewalls, and review share ACLs regularly.",
            confidence="high",
        ))
    anonymous_write = [
        f"{host.ip}:{share.protocol}:{share.name}"
        for host in hosts
        for share in host.shares
        if "WRITE" in share.anonymous_access.upper()
    ]
    if anonymous_write:
        findings.append(RiskFinding(
            severity="critical",
            category="Network File-Sharing Surface",
            finding="Anonymous write access is reachable on one or more file shares.",
            evidence="; ".join(anonymous_write[:12]),
            recommendation=(
                "Remove anonymous write access immediately, review recently written content, require authenticated "
                "least-privilege access, and restrict the service to approved client networks."
            ),
            confidence="high",
        ))

    cleartext_ports = {21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP", 389: "LDAP", 1883: "MQTT"}
    cleartext = [
        f"{host.ip}:{port}/{cleartext_ports[port]}"
        for host in hosts
        for port in cleartext_ports
        if port in host.open_ports
    ]
    if cleartext:
        findings.append(RiskFinding(
            severity="high" if any(":23/" in item for item in cleartext) else "medium",
            category="Network Protocol Hygiene",
            finding="Legacy or potentially cleartext application protocols are reachable across the assessed LAN.",
            evidence="; ".join(cleartext[:16]),
            recommendation=(
                "Disable unused legacy protocols, require encrypted replacements or STARTTLS with enforced policy, "
                "and restrict remaining listeners to explicitly approved clients."
            ),
            confidence="high",
        ))

    data_ports = {
        2375: "Docker API",
        3306: "MySQL",
        5432: "PostgreSQL",
        6379: "Redis",
        9200: "Elasticsearch",
        11211: "Memcached",
        27017: "MongoDB",
    }
    data_services = [
        f"{host.ip}:{port}/{data_ports[port]}"
        for host in hosts
        for port in data_ports
        if port in host.open_ports and host.ip != profile.local_ip
    ]
    if data_services:
        findings.append(RiskFinding(
            severity="critical" if any(":2375/" in item for item in data_services) else "high",
            category="East-West Data-Service Exposure",
            finding="Database, cache, search, or container-control services are laterally reachable.",
            evidence="; ".join(data_services[:16]),
            recommendation=(
                "Place data/control services on application or management segments, restrict source addresses, "
                "and require service authentication and TLS."
            ),
            confidence="high",
        ))

    gateway = next((host for host in hosts if host.ip == profile.gateway), None)
    gateway_admin_ports = {22, 23, 80, 443, 8080, 8443}
    if gateway is not None:
        reachable = sorted(gateway_admin_ports.intersection(gateway.open_ports))
        if reachable:
            findings.append(RiskFinding(
                severity="high" if 23 in reachable else "medium",
                category="Infrastructure Management Exposure",
                finding="The default gateway exposes management surfaces to the assessed client segment.",
                evidence=f"{gateway.ip} exposes management-associated port(s): {','.join(map(str, reachable))}",
                recommendation=(
                    "Restrict gateway administration to a dedicated management VLAN or approved administrator "
                    "addresses, disable legacy management protocols, and require MFA where supported."
                ),
                confidence="medium",
            ))

    ordinary_families = {host.os_family for host in hosts if host.os_family in {"windows", "linux", "macOS"}}
    embedded = [host.ip for host in hosts if host.os_family == "smart/embedded"]
    if embedded and ordinary_families:
        findings.append(RiskFinding(
            severity="medium",
            category="Network Topology / Segmentation",
            finding="Smart/embedded and general-purpose systems share the assessed IP segment.",
            evidence=(
                f"smart/embedded={','.join(embedded[:10])}; general-purpose platform categories="
                f"{','.join(sorted(ordinary_families))}"
            ),
            recommendation=(
                "Place untrusted IoT/embedded devices in a restricted VLAN, deny unnecessary east-west traffic, "
                "and allow only required DNS, NTP, controller, and update destinations."
            ),
            confidence="medium",
        ))

    web_admin = [
        finding.url
        for host in hosts
        for finding in host.web_findings
        if finding.url.startswith("http://")
        and any(marker in finding.url.casefold() for marker in ("/admin", "/login", "/setup", "/config"))
    ]
    if web_admin:
        findings.append(RiskFinding(
            severity="medium",
            category="Web Management Exposure",
            finding="Management-related web paths are reachable over unencrypted HTTP.",
            evidence="; ".join(web_admin[:12]),
            recommendation="Move administration to trusted HTTPS endpoints and restrict access to management clients.",
            confidence="medium",
        ))

    unknown = [host.ip for host in hosts if host.os_family == "unknown"]
    if hosts and len(unknown) / len(hosts) >= 0.4:
        findings.append(RiskFinding(
            severity="info",
            category="Asset Visibility Gap",
            finding="A large portion of discovered assets lack a reliable platform classification.",
            evidence=f"{len(unknown)} of {len(hosts)} assets remain unknown: {','.join(unknown[:12])}",
            recommendation=(
                "Correlate DHCP, switch/controller, endpoint-management, and authenticated inventory data before "
                "making patch or segmentation decisions."
            ),
            confidence="high",
        ))

    for host in hosts:
        for risk in host.risks:
            if risk.cve_ids:
                findings.append(risk)
    return deduplicate_risks(findings)
