from __future__ import annotations

import ipaddress
import logging
from collections.abc import Iterable
from typing import Any

from .models import Direction, PacketEvent
from .privacy import bounded_payload


LOGGER = logging.getLogger(__name__)

TCP_APPLICATION_PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpc",
    135: "msrpc",
    139: "netbios",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "smtps",
    513: "rlogin",
    514: "rsh",
    515: "lpd",
    587: "smtp",
    636: "ldaps",
    873: "rsync",
    902: "vmware-admin",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    2375: "docker-api",
    2376: "docker-api-tls",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5672: "amqp",
    5985: "winrm-http",
    5986: "winrm-https",
    6379: "redis",
    6443: "kubernetes-api",
    8006: "proxmox-admin",
    8080: "http-alt",
    8443: "https-alt",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

UDP_APPLICATION_PORTS = {
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    69: "tftp",
    123: "ntp",
    137: "nbns",
    138: "netbios-datagram",
    161: "snmp",
    162: "snmp-trap",
    500: "ike",
    514: "syslog",
    1900: "ssdp",
    3702: "ws-discovery",
    4500: "ipsec-nat-t",
    5353: "mdns",
    5355: "llmnr",
}


class PacketParseError(ValueError):
    pass


def _ip(value: str) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _network_values(networks: Iterable[str | ipaddress._BaseNetwork]) -> tuple[ipaddress._BaseNetwork, ...]:
    parsed = []
    for value in networks:
        try:
            parsed.append(value if isinstance(value, ipaddress._BaseNetwork) else ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    return tuple(parsed)


def classify_direction(
    src_ip: str,
    dst_ip: str,
    authorized_networks: Iterable[str | ipaddress._BaseNetwork],
    local_ips: Iterable[str],
    dst_mac: str = "",
) -> Direction:
    src = _ip(src_ip)
    dst = _ip(dst_ip)
    local = set(local_ips)
    if dst_mac.lower() == "ff:ff:ff:ff:ff:ff" or dst_ip == "255.255.255.255":
        return Direction.BROADCAST
    if dst and dst.is_multicast:
        return Direction.MULTICAST
    if (src and src.is_link_local) or (dst and dst.is_link_local):
        return Direction.LINK_LOCAL
    if not src or not dst:
        return Direction.UNKNOWN
    networks = _network_values(authorized_networks)
    src_internal = any(src in network for network in networks if src.version == network.version)
    dst_internal = any(dst in network for network in networks if dst.version == network.version)
    if src_ip in local and dst_internal:
        return Direction.LOCAL_TO_INTERNAL
    if dst_ip in local and src_internal:
        return Direction.INTERNAL_TO_LOCAL
    if src_internal and dst_internal:
        return Direction.INTERNAL_TO_INTERNAL
    if src_internal and not dst_internal:
        return Direction.INTERNAL_TO_EXTERNAL
    if not src_internal and dst_internal:
        return Direction.EXTERNAL_TO_INTERNAL_VISIBLE
    return Direction.UNKNOWN


def infer_application(transport: str, src_port: int | None, dst_port: int | None, payload: bytes = b"") -> str:
    ports = TCP_APPLICATION_PORTS if transport == "TCP" else UDP_APPLICATION_PORTS
    application = ports.get(dst_port or -1) or ports.get(src_port or -1) or "unknown"
    if transport == "TCP" and any(5900 <= port <= 5999 for port in (src_port or 0, dst_port or 0)):
        application = "vnc"
    upper = payload[:24].upper()
    if payload.startswith(b"\xffSMB") or b"\xffSMB" in payload[:96]:
        return "smb1"
    if upper.startswith((b"GET ", b"POST ", b"PUT ", b"HEAD ", b"HTTP/")):
        return "http"
    if upper.startswith((b"USER ", b"PASS ")) and application == "unknown":
        return "ftp"
    if payload.startswith(b"SSH-"):
        return "ssh"
    if payload.startswith(b"RFB "):
        return "vnc"
    if transport == "UDP" and payload and payload[0] & 0xC0 == 0xC0 and (src_port == 443 or dst_port == 443):
        return "quic"
    return application


def _layer(packet: Any, name: str) -> Any | None:
    try:
        if packet.haslayer(name):
            return packet[name]
    except (AttributeError, KeyError, TypeError):
        pass
    return None


def _raw_bytes(packet: Any) -> bytes:
    raw = _layer(packet, "Raw")
    if raw is None:
        return b""
    try:
        return bytes(raw.load)
    except (AttributeError, TypeError, ValueError):
        return b""


def _dns_details(packet: Any) -> dict[str, Any]:
    details: dict[str, Any] = {}
    dns = _layer(packet, "DNS")
    if dns is None:
        return details
    try:
        details["dns_response"] = bool(int(dns.qr))
        details["dns_rcode"] = int(dns.rcode)
        if getattr(dns, "qd", None) is not None:
            raw_name = dns.qd.qname
            if isinstance(raw_name, bytes):
                raw_name = raw_name.decode("idna", errors="replace")
            details["dns_query"] = str(raw_name).rstrip(".")[:253]
            details["dns_qtype"] = int(getattr(dns.qd, "qtype", 0))
    except (AttributeError, TypeError, ValueError):
        details["dns_malformed"] = True
    return details


def _protocol_details(application: str, payload: bytes, packet: Any) -> dict[str, Any]:
    details = _dns_details(packet) if application in {"dns", "mdns", "llmnr", "nbns"} else {}
    if application == "smb1" or b"\xffSMB" in payload[:96]:
        details["smb_version"] = "SMBv1"
    if len(payload) >= 3 and payload[0] in {20, 21, 22, 23} and payload[1] == 3:
        tls_versions = {0: "SSLv3", 1: "TLS1.0", 2: "TLS1.1", 3: "TLS1.2", 4: "TLS1.3"}
        details["tls_record_version"] = tls_versions.get(payload[2], f"3.{payload[2]}")
        details["tls_evidence"] = "record-layer version observed; negotiation not confirmed"
        if len(payload) >= 46 and payload[0] == 22 and payload[5] == 2:
            session_id_length = payload[43]
            cipher_offset = 44 + session_id_length
            if cipher_offset + 2 <= len(payload):
                cipher_id = int.from_bytes(payload[cipher_offset:cipher_offset + 2], "big")
                weak_selected = {
                    0x0000: "TLS_NULL_WITH_NULL_NULL",
                    0x0001: "TLS_RSA_WITH_NULL_MD5",
                    0x0002: "TLS_RSA_WITH_NULL_SHA",
                    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
                    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
                    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
                    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
                    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                }
                if cipher_id in weak_selected:
                    details["tls_selected_cipher"] = weak_selected[cipher_id]
                    details["tls_cipher_evidence"] = "ServerHello selected-cipher field parsed"
    snmp = _layer(packet, "SNMP")
    if snmp is not None:
        try:
            details["snmp_version"] = int(snmp.version) + 1
        except (AttributeError, TypeError, ValueError):
            pass
    if application in {"snmp", "snmp-trap"} and "snmp_version" not in details:
        for index in range(min(12, max(0, len(payload) - 2))):
            if payload[index:index + 2] == b"\x02\x01" and payload[index + 2] in {0, 1, 3}:
                details["snmp_version"] = payload[index + 2] + 1
                break
    return details


def normalize_packet(
    packet: Any,
    interface: str,
    authorized_networks: Iterable[str | ipaddress._BaseNetwork],
    local_ips: Iterable[str],
    timestamp: float | None = None,
) -> PacketEvent | None:
    """Normalize a Scapy-like packet without retaining the packet object."""
    try:
        ether = _layer(packet, "Ether")
        src_mac = str(getattr(ether, "src", "") or "")
        dst_mac = str(getattr(ether, "dst", "") or "")
        vlan = _layer(packet, "Dot1Q")
        vlan_id = int(vlan.vlan) if vlan is not None else None
        packet_time = float(timestamp if timestamp is not None else getattr(packet, "time", 0.0))
        packet_length = int(len(packet))

        arp = _layer(packet, "ARP")
        if arp is not None:
            src_ip = str(getattr(arp, "psrc", "") or "")
            dst_ip = str(getattr(arp, "pdst", "") or "")
            operation = int(getattr(arp, "op", 0) or 0)
            return PacketEvent(
                timestamp=packet_time,
                interface=interface,
                src_ip=src_ip,
                dst_ip=dst_ip,
                transport="ARP",
                application="arp",
                packet_length=packet_length,
                src_mac=str(getattr(arp, "hwsrc", src_mac) or src_mac),
                dst_mac=str(getattr(arp, "hwdst", dst_mac) or dst_mac),
                vlan_id=vlan_id,
                direction=classify_direction(src_ip, dst_ip, authorized_networks, local_ips, dst_mac),
                details={"arp_operation": operation, "arp_operation_name": "reply" if operation == 2 else "request" if operation == 1 else "other"},
            )

        network = _layer(packet, "IP") or _layer(packet, "IPv6")
        if network is None:
            return None
        src_ip = str(getattr(network, "src", "") or "")
        dst_ip = str(getattr(network, "dst", "") or "")
        tcp = _layer(packet, "TCP")
        udp = _layer(packet, "UDP")
        transport = "TCP" if tcp is not None else "UDP" if udp is not None else "OTHER"
        layer = tcp if tcp is not None else udp
        src_port = int(layer.sport) if layer is not None and getattr(layer, "sport", None) is not None else None
        dst_port = int(layer.dport) if layer is not None and getattr(layer, "dport", None) is not None else None
        payload = bounded_payload(_raw_bytes(packet))
        application = infer_application(transport, src_port, dst_port, payload)
        details = _protocol_details(application, payload, packet)
        if transport == "UDP" and application == "dhcp":
            details["discovery_protocol"] = "DHCP"
        flags = str(getattr(tcp, "flags", "") or "") if tcp is not None else ""
        return PacketEvent(
            timestamp=packet_time,
            interface=interface,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            transport=transport,
            application=application,
            packet_length=packet_length,
            tcp_flags=flags,
            payload_sample=payload,
            src_mac=src_mac,
            dst_mac=dst_mac,
            vlan_id=vlan_id,
            direction=classify_direction(src_ip, dst_ip, authorized_networks, local_ips, dst_mac),
            details=details,
        )
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError) as exc:
        raise PacketParseError(f"could not normalize captured packet: {exc}") from exc
