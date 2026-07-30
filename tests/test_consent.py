from argparse import Namespace

from lanrecon_pro import cli


def _args(**overrides):
    values = {
        "no_nmap": False,
        "use_nmap": False,
        "os_detect": False,
        "trace_routes": False,
        "share_enum": False,
    }
    values.update(overrides)
    return Namespace(**values)


def test_unattended_run_never_uses_nmap_without_flag(monkeypatch):
    monkeypatch.setattr(cli, "has_nmap", lambda: True)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    assert cli._nmap_consent(_args(), "subnet", "192.168.1.0/24") is False


def test_explicit_use_nmap_flag_is_consent(monkeypatch):
    monkeypatch.setattr(cli, "has_nmap", lambda: True)
    assert cli._nmap_consent(_args(use_nmap=True), "subnet", "192.168.1.0/24") is True


def test_no_nmap_overrides_availability(monkeypatch):
    monkeypatch.setattr(cli, "has_nmap", lambda: True)
    assert cli._nmap_consent(_args(no_nmap=True), "endpoint", "192.168.1.10") is False


def test_share_enumeration_is_named_in_interactive_consent(monkeypatch):
    monkeypatch.setattr(cli, "has_nmap", lambda: True)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    prompts = []
    monkeypatch.setattr(cli.Confirm, "ask", lambda prompt, default: prompts.append(prompt) or False)
    assert cli._nmap_consent(_args(share_enum=True), "subnet", "192.168.1.0/24") is False
    assert "anonymous SMB/NFS share enumeration" in prompts[0]
