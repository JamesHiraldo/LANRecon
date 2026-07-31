import ipaddress
import inspect

import pytest

from lanrecon_pro.arp_inventory import build_arp_inventory, normalize_mac
from lanrecon_pro.cli import build_hosts, parse_ports
from lanrecon_pro.fingerprint import infer_os_family
from lanrecon_pro.models import HostResult, NetworkProfile, RouteHop
from lanrecon_pro.nmaper import _parse_nfs_shares, _parse_smb_shares
from lanrecon_pro.netinfo import _public_ip, build_profile
from lanrecon_pro.risks import assess_port_risks, assess_share_risks, deduplicate_risks
from lanrecon_pro.topology import build_topology


def test_parse_ports_handles_lists_ranges_and_duplicates():
    assert parse_ports("443,80,8000-8002,443") == [80, 443, 8000, 8001, 8002]


@pytest.mark.parametrize("raw", ["0", "65536", "90-80"])
def test_parse_ports_rejects_unsafe_values(raw):
    with pytest.raises(ValueError):
        parse_ports(raw)


def test_build_hosts_marks_infrastructure_roles():
    profile = NetworkProfile(
        hostname="analyst-pc",
        local_ip="192.168.10.20",
        cidr="192.168.10.0/24",
        gateway="192.168.10.1",
        dns_servers=["192.168.10.1", "192.168.10.53"],
        mac_address="00:11:22:33:44:55",
    )
    hosts = build_hosts(
        profile,
        ["192.168.10.30"],
        {},
        ipaddress.IPv4Network(profile.cidr),
        include_infrastructure=True,
    )
    by_ip = {host.ip: host for host in hosts}
    assert by_ip["192.168.10.20"].roles == ["local-endpoint"]
    assert by_ip["192.168.10.1"].roles == ["gateway", "dns-server"]
    assert by_ip["192.168.10.53"].roles == ["dns-server"]


def test_topology_distinguishes_observed_from_inferred_links():
    profile = NetworkProfile(local_ip="192.168.1.10", gateway="192.168.1.1", dns_servers=["192.168.1.1"])
    hosts = [HostResult("192.168.1.1"), HostResult("192.168.1.25"), HostResult("192.168.1.30")]
    links = build_topology(profile, hosts, {"192.168.1.25": "aa:bb:cc:dd:ee:ff"})
    indexed = {(link.source, link.target, link.relationship): link for link in links}
    assert indexed[("192.168.1.10", "192.168.1.25", "layer-2 neighbor")].confidence == "high"
    assert indexed[("192.168.1.1", "192.168.1.30", "subnet inventory grouping")].confidence == "low"


def test_risk_mapping_is_evidence_based_and_sorted():
    risks = assess_port_risks("192.168.1.25", {23: "telnet", 2375: "docker"})
    risks = deduplicate_risks(risks)
    assert risks[0].severity == "critical"
    assert any("192.168.1.25:2375" in risk.evidence for risk in risks)


def test_arp_inventory_filters_scope_and_normalizes_mac(monkeypatch):
    monkeypatch.setattr("lanrecon_pro.arp_inventory.vendor_for_mac", lambda mac: "Example Vendor")
    entries = build_arp_inventory(
        "192.168.1.0/24",
        {
            "192.168.1.25": "AA-BB-CC-DD-EE-FF",
            "10.0.0.2": "00:11:22:33:44:55",
            "192.168.1.255": "ff:ff:ff:ff:ff:ff",
        },
    )
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert [(entry.ip, entry.mac_address, entry.vendor) for entry in entries] == [
        ("192.168.1.25", "aa:bb:cc:dd:ee:ff", "Example Vendor")
    ]


@pytest.mark.parametrize(
    ("os_guess", "vendor", "ports", "expected"),
    [
        ("Microsoft Windows 11", "unknown", {}, "windows"),
        ("Linux 6.x", "unknown", {}, "linux"),
        ("Apple Mac OS X", "Apple", {}, "macOS"),
        ("OpenWrt Linux", "TP-Link", {}, "smart/embedded"),
        ("unknown", "unknown", {445: "microsoft-ds"}, "windows"),
    ],
)
def test_platform_categorization(os_guess, vendor, ports, expected):
    assert infer_os_family(os_guess, vendor, ports)[0] == expected


def test_share_parsers_and_anonymous_access_risk():
    smb = _parse_smb_shares("""
account_used: guest
Public:
  Type: STYPE_DISKTREE
  Anonymous access: READ/WRITE
ADMIN$
  Type: STYPE_DISKTREE_HIDDEN
  Anonymous access: <none>
""")
    nfs = _parse_nfs_shares("/srv/media 192.168.1.0/255.255.255.0\n/srv/public *")
    assert [(share.name, share.anonymous_access) for share in smb] == [("Public", "READ/WRITE"), ("ADMIN$", "<none>")]
    assert nfs[1].allowed_clients == "*"
    risks = assess_share_risks("192.168.1.25", smb + nfs)
    assert any(risk.severity == "critical" and "Public" in risk.finding for risk in risks)
    assert any(risk.category == "NFS Export Exposure" for risk in risks)


def test_traceroute_hops_become_observed_topology_links():
    profile = NetworkProfile(local_ip="192.168.1.10", gateway="192.168.1.1")
    host = HostResult("10.10.10.5", route_hops=[RouteHop(1, "192.168.1.1", rtt_ms="1.2"), RouteHop(2, "10.10.10.5", rtt_ms="3.4")])
    links = build_topology(profile, [host], {})
    assert any(link.relationship == "observed traceroute hop" and link.confidence == "high" for link in links)


def test_public_ip_is_automatic_but_can_be_disabled(monkeypatch):
    class Response:
        ok = True
        text = "203.0.113.20"

    calls = []
    monkeypatch.setattr("lanrecon_pro.netinfo.requests.get", lambda url, **kwargs: calls.append((url, kwargs)) or Response())
    # Documentation prefixes are considered private by current ipaddress data,
    # so use an ordinary public resolver address for the validation check.
    Response.text = "8.8.8.8"
    assert _public_ip() == "8.8.8.8"
    assert calls[0][1]["allow_redirects"] is False
    assert inspect.signature(build_profile).parameters["include_public_ip"].default is True
