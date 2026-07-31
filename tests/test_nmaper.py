from types import SimpleNamespace

from lanrecon_pro import nmaper


class FakeHost(dict):
    def all_protocols(self):
        return [key for key in ("tcp", "udp") if key in self]


class FakeScanner:
    def __init__(self, host):
        self.host = host
        self.arguments = ""

    def scan(self, hosts, arguments, timeout):
        self.arguments = arguments

    def all_hosts(self):
        return ["192.168.1.25"]

    def __getitem__(self, host):
        return self.host


def test_os_and_route_options_are_fixed_and_parsed(monkeypatch):
    host = FakeHost({
        "tcp": {445: {
            "state": "open",
            "name": "microsoft-ds",
            "product": "Windows",
            "version": "11",
            "extrainfo": "workgroup: WORKGROUP",
            "cpe": "cpe:/o:microsoft:windows_11",
        }},
        "osmatch": [{"name": "Microsoft Windows 11", "accuracy": "98"}],
        "trace": {"hops": [{"ttl": "1", "ipaddr": "192.168.1.1", "host": "router", "rtt": "1.1"}]},
    })
    scanner = FakeScanner(host)
    monkeypatch.setattr(nmaper, "has_nmap", lambda: True)
    monkeypatch.setattr(nmaper, "nmap", SimpleNamespace(PortScanner=lambda: scanner))
    result = nmaper.nmap_service_scan(["192.168.1.25"], "22,445", os_detect=True, trace_routes=True)
    assert " -O " in scanner.arguments
    assert "--traceroute" in scanner.arguments
    assert result["192.168.1.25"]["os_accuracy"] == "98"
    assert result["192.168.1.25"]["route_hops"][0].ip == "192.168.1.1"
    assert result["192.168.1.25"]["service_details"][445] == {
        "protocol": "tcp",
        "name": "microsoft-ds",
        "product": "Windows",
        "version": "11",
        "extra_info": "workgroup: WORKGROUP",
        "cpe": "cpe:/o:microsoft:windows_11",
    }


def test_share_scan_selects_only_named_discovery_scripts(monkeypatch):
    host = FakeHost({
        "hostscript": [{
            "id": "smb-enum-shares",
            "output": "Public:\n  Type: STYPE_DISKTREE\n  Anonymous access: READ",
        }],
    })
    scanner = FakeScanner(host)
    monkeypatch.setattr(nmaper, "has_nmap", lambda: True)
    monkeypatch.setattr(nmaper, "nmap", SimpleNamespace(PortScanner=lambda: scanner))
    result = nmaper.nmap_share_scan(["192.168.1.25"])
    assert "smb-enum-shares,nfs-showmount" in scanner.arguments
    assert "smb-brute" not in scanner.arguments
    assert "smbusername" not in scanner.arguments
    assert result["192.168.1.25"][0].name == "Public"
