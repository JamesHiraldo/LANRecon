import argparse
import io
import json
import signal
import sys
import time
from pathlib import Path

import pytest

from lanrecon_pro import cli
from lanrecon_pro.active_assessment import arp_preflight
from lanrecon_pro.active_assessment.arp_adapter import build_arpspoof_argv
from lanrecon_pro.active_assessment.arp_models import (
    ARPAssessmentRequest,
    ARPInterface,
    ProcessResult,
)
from lanrecon_pro.active_assessment.arp_restoration import evaluate_restoration, restore_only
from lanrecon_pro.active_assessment.authorization import (
    EXACT_AUTHORIZATION_PHRASE,
    exact_phrase_confirmed,
    validate_unattended_authorization,
)
from lanrecon_pro.active_assessment.process_manager import ARPProcessManager
from lanrecon_pro.models import NetworkProfile
from lanrecon_pro.passive.analyzer import PassiveAnalyzer
from lanrecon_pro.passive.correlator import AuthorizedARPRegistry
from lanrecon_pro.passive.models import Direction, PacketEvent, PassiveFinding, PassiveSettings


def _request(**overrides):
    values = {
        "tool_provider": "alandau-windows",
        "tool_path": r"C:\SecurityTools\arpspoof.exe",
        "target_ip": "192.168.50.25",
        "gateway_ip": "192.168.50.1",
        "interface": "Ethernet",
        "duration_seconds": 30,
        "authorization_reference": "LAB-2026-001",
        "acknowledge_disruption": True,
        "acknowledge_sensitive_data": True,
    }
    values.update(overrides)
    return ARPAssessmentRequest(**values)


def _interface():
    return ARPInterface(
        name="Ethernet",
        tool_name=r"\Device\NPF_{11111111-1111-1111-1111-111111111111}",
        ipv4_address="192.168.50.10",
        netmask="255.255.255.0",
        mac_address="00:11:22:33:44:55",
    )


def _mock_tool_validation(monkeypatch):
    monkeypatch.setattr(arp_preflight, "validate_tool_path", lambda *_args: Path(__file__))
    monkeypatch.setattr(arp_preflight, "binary_architecture", lambda _path, _provider: "x64")
    monkeypatch.setattr(arp_preflight, "process_architecture", lambda: "x64")
    monkeypatch.setattr(arp_preflight, "sha256_file", lambda _path: "a" * 64)
    monkeypatch.setattr(arp_preflight, "file_version", lambda _path: "1.0.0.0")


def _preflight(monkeypatch, request=None, **overrides):
    _mock_tool_validation(monkeypatch)
    values = {
        "platform_name": "windows",
        "administrator": True,
        "capture_driver_available": True,
        "selected_interface": _interface(),
        "neighbors": {
            "192.168.50.25": "00:aa:bb:cc:dd:25",
            "192.168.50.1": "00:aa:bb:cc:dd:01",
        },
        "forwarding_enabled": False,
    }
    values.update(overrides)
    return arp_preflight.run_preflight(request or _request(), **values)


def test_feature_is_disabled_by_default_and_normal_flags_do_not_enable_it(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["lanrecon-pro", "--auto"])
    args = cli._parse_args()
    assert args.authorized_arp_assessment is False
    assert args.arp_restore_only is False
    assert cli._arp_option_used(args) is False
    monkeypatch.setattr(sys, "argv", ["lanrecon-pro", "--auto", "--no-public-ip"])
    assert cli._parse_args().public_ip is False


def test_exact_authorization_phrase_is_required():
    assert exact_phrase_confirmed(EXACT_AUTHORIZATION_PHRASE)
    assert not exact_phrase_confirmed("yes")
    assert not exact_phrase_confirmed(EXACT_AUTHORIZATION_PHRASE.lower())
    assert not exact_phrase_confirmed(EXACT_AUTHORIZATION_PHRASE + " ")


@pytest.mark.parametrize(
    "missing",
    ["tool_provider", "authorization_reference", "target_ip", "gateway_ip", "interface", "duration_seconds"],
)
def test_unattended_authorization_requires_complete_scope(missing):
    values = {
        "mode_enabled": True,
        "tool_provider": "alandau-windows",
        "authorization_reference": "LAB-1",
        "target_ip": "192.168.1.25",
        "gateway_ip": "192.168.1.1",
        "interface": "Ethernet",
        "duration_seconds": 30,
        "acknowledge_disruption": True,
        "acknowledge_sensitive_data": True,
    }
    values[missing] = None if missing == "duration_seconds" else ""
    with pytest.raises(ValueError):
        validate_unattended_authorization(**values)


@pytest.mark.parametrize(
    ("target", "message"),
    [
        ("192.168.50.0/24", "exactly one IPv4"),
        ("192.168.50.255", "broadcast"),
        ("8.8.8.8", "private"),
        ("192.168.51.25", "off-link"),
        ("192.168.50.10", "local LANRecon host"),
        ("192.168.50.1", "target and gateway"),
    ],
)
def test_scope_rejections(monkeypatch, target, message):
    _mock_tool_validation(monkeypatch)
    neighbors = {
        target: "00:aa:bb:cc:dd:25",
        "192.168.50.1": "00:aa:bb:cc:dd:01",
    }
    with pytest.raises(arp_preflight.ARPPreflightError) as caught:
        arp_preflight.run_preflight(
            _request(target_ip=target),
            platform_name="windows",
            administrator=True,
            capture_driver_available=True,
            selected_interface=_interface(),
            neighbors=neighbors,
            forwarding_enabled=False,
        )
    assert message in str(caught.value)


def test_unsupported_os_npcap_privilege_and_interface_fail_safely(monkeypatch):
    _mock_tool_validation(monkeypatch)
    monkeypatch.setattr(
        arp_preflight,
        "resolve_interface",
        lambda _name, _platform: (_ for _ in ()).throw(ValueError("invalid interface")),
    )
    with pytest.raises(arp_preflight.ARPPreflightError) as caught:
        arp_preflight.run_preflight(
            _request(),
            platform_name="linux",
            administrator=False,
            capture_driver_available=False,
            neighbors={},
        )
    text = str(caught.value)
    assert "not linux" in text
    assert "root privileges" in text
    assert "libpcap/libnet" in text
    assert "invalid interface" in text


def test_missing_and_suspicious_executables_are_rejected(tmp_path):
    with pytest.raises(ValueError, match="does not exist"):
        arp_preflight.validate_tool_path(
            str((tmp_path / "missing-arpspoof.exe").resolve()),
            "alandau-windows",
            "windows",
        )
    suspicious = tmp_path / "Downloads" / "arpspoof.exe"
    suspicious.parent.mkdir()
    suspicious.write_bytes(b"MZ")
    with pytest.raises(ValueError, match="download"):
        arp_preflight.validate_tool_path(str(suspicious.resolve()), "alandau-windows", "windows")


def test_valid_preflight_records_mappings_and_never_requires_forwarding(monkeypatch):
    result = _preflight(monkeypatch)
    assert result.target_mac == "00:aa:bb:cc:dd:25"
    assert result.gateway_mac == "00:aa:bb:cc:dd:01"
    assert result.forwarding_required is False
    assert result.tool_sha256 == "a" * 64


def test_linux_dsniff_preflight_requires_preconfigured_forwarding(monkeypatch):
    request = _request(
        tool_provider="dsniff-linux",
        tool_path="/usr/sbin/arpspoof",
        interface="eth0",
    )
    linux_interface = ARPInterface(
        name="eth0",
        tool_name="eth0",
        ipv4_address="192.168.50.10",
        netmask="255.255.255.0",
        mac_address="00:11:22:33:44:55",
    )
    with pytest.raises(arp_preflight.ARPPreflightError, match="forwarding must already be enabled"):
        _preflight(
            monkeypatch,
            request=request,
            platform_name="linux",
            selected_interface=linux_interface,
            forwarding_enabled=False,
        )
    result = _preflight(
        monkeypatch,
        request=request,
        platform_name="linux",
        selected_interface=linux_interface,
        forwarding_enabled=True,
    )
    assert result.platform_name == "linux"
    assert result.request.tool_provider == "dsniff-linux"
    assert result.forwarding_required is True
    assert result.os_ip_forwarding_enabled is True
    assert result.capture_backend == "libpcap/libnet"


def test_linux_provider_builds_single_target_bidirectional_argv(monkeypatch):
    request = _request(
        tool_provider="dsniff-linux",
        tool_path="/usr/sbin/arpspoof",
        interface="eth0",
    )
    result = _preflight(
        monkeypatch,
        request=request,
        platform_name="linux",
        selected_interface=ARPInterface(
            "eth0", "eth0", "192.168.50.10", "255.255.255.0", "00:11:22:33:44:55"
        ),
        forwarding_enabled=True,
    )
    assert build_arpspoof_argv(result) == [
        str(Path(__file__)),
        "-i",
        "eth0",
        "-c",
        "own",
        "-t",
        "192.168.50.25",
        "-r",
        "192.168.50.1",
    ]


def _cli_args(tmp_path, **overrides):
    values = {
        "authorized_arp_assessment": True,
        "arp_tool_provider": "alandau-windows",
        "arp_tool_path": r"C:\SecurityTools\arpspoof.exe",
        "arp_target": "192.168.50.25",
        "arp_gateway": "192.168.50.1",
        "arp_interface": "Ethernet",
        "arp_duration": 30,
        "arp_authorization_reference": "LAB-2026-001",
        "arp_acknowledge_disruption": True,
        "arp_acknowledge_sensitive_data": True,
        "arp_dry_run": True,
        "arp_restore_only": False,
        "auto": False,
        "cidr": None,
        "inspect": None,
        "scope": None,
        "use_nmap": False,
        "no_nmap": False,
        "os_detect": False,
        "trace_routes": False,
        "share_enum": False,
        "web_check": False,
        "graph": False,
        "top_ports": 0,
        "ports": "",
        "sniff_only": False,
        "live_sniff": False,
        "sniff_filter": "arp or ip or ip6",
        "sniff_promiscuous": False,
        "save_pcap": None,
        "unsafe_store_payloads": False,
        "output_dir": str(tmp_path),
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def test_dry_run_launches_no_child_process(monkeypatch, tmp_path):
    from lanrecon_pro.active_assessment import process_manager

    validated = _preflight(monkeypatch, request=_request(dry_run=True))
    monkeypatch.setattr(arp_preflight, "run_preflight", lambda _request: validated)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    launched = []
    monkeypatch.setattr(process_manager.ARPProcessManager, "start", lambda *_args: launched.append(True))
    cli._run_authorized_arp_assessment(
        _cli_args(tmp_path),
        NetworkProfile(local_ip="192.168.50.10", gateway="192.168.50.1", interface="Ethernet"),
        argparse.ArgumentParser(),
    )
    assert launched == []
    audits = list(tmp_path.glob("lanrecon_arp_audit_*.json"))
    assert len(audits) == 1
    assert json.loads(audits[0].read_text())["termination_reason"] == "dry_run_completed_no_process_started"


class _FakeProcess:
    def __init__(self, argv, **kwargs):
        self.argv = argv
        self.kwargs = kwargs
        self.pid = 4242
        self.stdout = io.StringIO("Unspoofing\nDone\n")
        self.stderr = io.StringIO("")
        self.returncode = None
        self.signals = []
        self.terminated = 0
        self.killed = 0

    def poll(self):
        return self.returncode

    def send_signal(self, value):
        self.signals.append(value)
        self.returncode = 0

    def wait(self, timeout=None):
        self.returncode = 0
        return 0

    def terminate(self):
        self.terminated += 1
        self.returncode = 1

    def kill(self):
        self.killed += 1
        self.returncode = 1


def test_timeout_uses_structured_no_shell_process_and_repeated_stop_is_safe(tmp_path):
    created = []

    def factory(argv, **kwargs):
        process = _FakeProcess(argv, **kwargs)
        created.append(process)
        return process

    manager = ARPProcessManager(tmp_path / "assessment.lock", popen_factory=factory)
    argv = [r"C:\Tools & Review\arpspoof.exe", "-i", r"\Device\NPF_{GUID}", "192.168.1.25", "192.168.1.1"]
    manager.start(argv)
    result = manager.wait(0)
    manager.stop()
    assert created[0].argv == argv
    assert created[0].kwargs["shell"] is False
    assert result.termination_reason == "duration_expired"
    assert len(created[0].signals) == 1
    assert created[0].terminated == 0


def test_ctrl_c_path_requests_restoration(monkeypatch, tmp_path):
    created = []
    manager = ARPProcessManager(tmp_path / "assessment.lock", popen_factory=lambda argv, **kwargs: created.append(_FakeProcess(argv, **kwargs)) or created[-1])
    manager.start([r"C:\Tools\arpspoof.exe", "-i", r"\Device\NPF_{GUID}", "192.168.1.25", "192.168.1.1"])
    monkeypatch.setattr(time, "sleep", lambda _seconds: (_ for _ in ()).throw(KeyboardInterrupt()))
    result = manager.wait(30)
    assert result.termination_reason == "operator_interrupt"
    assert result.graceful_stop_requested is True
    assert created[0].signals


def test_linux_process_uses_new_session_and_sigint_cleanup(tmp_path):
    created = []
    manager = ARPProcessManager(
        tmp_path / "assessment.lock",
        popen_factory=lambda argv, **kwargs: created.append(_FakeProcess(argv, **kwargs)) or created[-1],
        platform_name="linux",
    )
    manager.start(["/usr/sbin/arpspoof", "-i", "eth0", "-t", "192.168.1.25", "-r", "192.168.1.1"])
    result = manager.wait(0)
    assert result.termination_reason == "duration_expired"
    assert created[0].kwargs["start_new_session"] is True
    assert created[0].signals == [signal.SIGINT]


def test_linux_cleanup_output_is_reported_as_attempted_not_confirmed(monkeypatch):
    request = _request(
        tool_provider="dsniff-linux",
        tool_path="/usr/sbin/arpspoof",
        interface="eth0",
    )
    preflight = _preflight(
        monkeypatch,
        request=request,
        platform_name="linux",
        selected_interface=ARPInterface(
            "eth0", "eth0", "192.168.50.10", "255.255.255.0", "00:11:22:33:44:55"
        ),
        forwarding_enabled=True,
    )
    result = evaluate_restoration(
        preflight,
        ProcessResult(
            "duration_expired",
            0,
            stderr="Cleaning up and re-arping targets...\n",
            graceful_stop_requested=True,
        ),
        neighbor_reader=lambda: {
            preflight.request.target_ip: preflight.target_mac,
            preflight.request.gateway_ip: preflight.gateway_mac,
        },
    )
    assert result.status == "attempted"
    assert result.tool_reported_unspoofing is True
    assert "cannot independently prove" in result.detail


def test_child_failure_is_not_reported_as_confirmed_restoration(monkeypatch):
    preflight = _preflight(monkeypatch)
    result = evaluate_restoration(
        preflight,
        ProcessResult("external_process_failed", 1, stdout="crashed", graceful_stop_requested=False),
        neighbor_reader=lambda: {
            preflight.request.target_ip: preflight.target_mac,
            preflight.request.gateway_ip: preflight.gateway_mac,
        },
    )
    assert result.status == "failed"
    assert "unconfirmed" in result.detail


def test_restore_only_never_starts_spoofing_and_verifies_recorded_process(monkeypatch, tmp_path):
    from lanrecon_pro.active_assessment import arp_restoration

    tool = tmp_path / "arpspoof.exe"
    tool.write_bytes(b"verified")
    state = tmp_path / "state.json"
    state.write_text(json.dumps({
        "schema_version": 1,
        "feature": "authorized_arp_assessment",
        "pid": 4242,
        "tool_path": str(tool),
        "tool_sha256": "hash",
        "interface": "Ethernet",
        "target_ip": "192.168.1.25",
        "target_mac": "00:aa:bb:cc:dd:25",
        "gateway_ip": "192.168.1.1",
        "gateway_mac": "00:aa:bb:cc:dd:01",
    }))

    class ExistingProcess:
        def exe(self):
            return str(tool)

        def is_running(self):
            return True

        def wait(self, timeout):
            return 0

    signals = []
    monkeypatch.setattr(arp_restoration, "sha256_file", lambda _path: "hash")
    monkeypatch.setattr(arp_restoration.signal, "CTRL_C_EVENT", 0, raising=False)
    monkeypatch.setattr(arp_restoration.os, "kill", lambda pid, sig: signals.append((pid, sig)))
    result = restore_only(
        state,
        process_factory=lambda _pid: ExistingProcess(),
        neighbor_reader=lambda: {},
    )
    assert result.status == "attempted"
    assert signals == [(4242, 0)]


def test_linux_restore_only_uses_sigint(monkeypatch, tmp_path):
    from lanrecon_pro.active_assessment import arp_restoration

    tool = tmp_path / "arpspoof"
    tool.write_bytes(b"verified")
    state = tmp_path / "state.json"
    state.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "feature": "authorized_arp_assessment",
                "platform": "linux",
                "tool_provider": "dsniff-linux",
                "pid": 5151,
                "tool_path": str(tool),
                "tool_sha256": "hash",
                "interface": "eth0",
                "target_ip": "192.168.1.25",
                "target_mac": "00:aa:bb:cc:dd:25",
                "gateway_ip": "192.168.1.1",
                "gateway_mac": "00:aa:bb:cc:dd:01",
            }
        )
    )

    class ExistingProcess:
        def exe(self):
            return str(tool)

        def is_running(self):
            return True

        def wait(self, timeout):
            return 0

    signals = []
    monkeypatch.setattr(arp_restoration, "sha256_file", lambda _path: "hash")
    monkeypatch.setattr(arp_restoration.os, "kill", lambda pid, sig: signals.append((pid, sig)))
    result = restore_only(state, process_factory=lambda _pid: ExistingProcess(), neighbor_reader=lambda: {})
    assert result.status == "attempted"
    assert signals == [(5151, signal.SIGINT)]


def test_restore_only_rejects_platform_provider_mismatch_without_signaling(monkeypatch, tmp_path):
    from lanrecon_pro.active_assessment import arp_restoration

    state = tmp_path / "state.json"
    state.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "feature": "authorized_arp_assessment",
                "platform": "linux",
                "tool_provider": "alandau-windows",
                "pid": 6161,
                "tool_path": "/usr/sbin/arpspoof",
                "tool_sha256": "hash",
                "interface": "eth0",
                "target_ip": "192.168.1.25",
                "target_mac": "00:aa:bb:cc:dd:25",
                "gateway_ip": "192.168.1.1",
                "gateway_mac": "00:aa:bb:cc:dd:01",
            }
        )
    )
    signals = []
    monkeypatch.setattr(arp_restoration.os, "kill", lambda pid, sig: signals.append((pid, sig)))
    result = restore_only(state, process_factory=lambda _pid: pytest.fail("process lookup must not run"))
    assert result.status == "failed"
    assert "inconsistent" in result.detail
    assert signals == []


def test_adapter_arguments_cannot_inject_a_shell(monkeypatch):
    request = _request(tool_path=r"C:\Tools & Review\arpspoof.exe")
    preflight = _preflight(monkeypatch, request=request)
    argv = build_arpspoof_argv(preflight)
    assert argv[0] == request.tool_path
    assert argv[-2:] == [request.target_ip, request.gateway_ip]
    assert isinstance(argv, list)


class _ARPDetector:
    detector_id = "ARP_TEST"

    def analyze(self, event, _context):
        if event.transport == "ARP":
            yield PassiveFinding(
                id="ARP_TEST",
                title="third-party ARP anomaly",
                severity="high",
                confidence="high",
                source="test",
                first_seen=event.timestamp,
                last_seen=event.timestamp,
            )


def test_passive_correlation_suppresses_only_authorized_arp_activity():
    registry = AuthorizedARPRegistry()
    registry.register(
        local_mac="00:11:22:33:44:55",
        target_ip="192.168.1.25",
        target_mac="00:aa:bb:cc:dd:25",
        gateway_ip="192.168.1.1",
        gateway_mac="00:aa:bb:cc:dd:01",
        authorization_reference="LAB-SECRET-REFERENCE",
        duration=60,
        now=100.0,
    )
    analyzer = PassiveAnalyzer(PassiveSettings(), workers=1, detectors=[_ARPDetector()], authorized_arp=registry)
    analyzer.start()
    analyzer.submit(PacketEvent(
        timestamp=101.0,
        interface="Ethernet",
        src_ip="192.168.1.1",
        dst_ip="192.168.1.25",
        transport="ARP",
        application="arp",
        src_mac="00:11:22:33:44:55",
        direction=Direction.INTERNAL_TO_INTERNAL,
    ))
    analyzer.submit(PacketEvent(
        timestamp=102.0,
        interface="Ethernet",
        src_ip="192.168.1.1",
        dst_ip="192.168.1.25",
        transport="ARP",
        application="arp",
        src_mac="00:de:ad:be:ef:01",
        direction=Direction.INTERNAL_TO_INTERNAL,
    ))
    analyzer.stop()
    analyzer.join(timeout=2)
    assert analyzer.detector_statistics_snapshot()["AUTHORIZED_INTERCEPTION_OBSERVATION"] == 1
    assert [finding.title for finding in analyzer.findings_snapshot()] == ["third-party ARP anomaly"]
    serialized = json.dumps(analyzer.build_report("Ethernet", 100.0, 103.0, False, "arp").to_dict())
    assert "LAB-SECRET-REFERENCE" not in serialized
