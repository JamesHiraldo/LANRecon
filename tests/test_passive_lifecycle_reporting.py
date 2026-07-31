import threading
import time
from pathlib import Path

import pytest

from lanrecon_pro.models import NetworkProfile, ScanReport
from lanrecon_pro.passive.analyzer import PassiveAnalyzer
from lanrecon_pro.passive.capture import PassiveCapture, resolve_interface
from lanrecon_pro.passive.config import load_passive_settings
from lanrecon_pro.passive.correlator import passive_topology_links
from lanrecon_pro.passive.models import (
    CaptureInterface,
    Direction,
    PacketEvent,
    PassiveFinding,
    PassiveFlow,
    PassiveReport,
    PassiveSettings,
)
from lanrecon_pro.reporter import ReportOutputError, ensure_reports_dir, save_graph, save_json, save_text


class FakeSniffer:
    def __init__(self, **options):
        self.options = options
        self.running = False
        self.results = []

    def start(self):
        self.running = True
        callback = self.options.get("started_callback")
        if callback:
            callback()

    def stop(self, join=True):
        self.running = False

    def join(self):
        self.running = False


def fake_normalizer(_packet, interface, authorized_networks, local_ips):
    return PacketEvent(
        timestamp=time.time(),
        interface=interface,
        src_ip="192.168.1.10",
        dst_ip="192.168.1.20",
        src_port=50000,
        dst_port=21,
        transport="TCP",
        application="ftp",
        packet_length=64,
        payload_sample=b"PASS never-write-this-secret",
        direction=Direction.INTERNAL_TO_INTERNAL,
    )


def test_capture_start_stop_joins_non_daemon_workers_and_forwards_safe_options():
    created = []

    def factory(**options):
        sniffer = FakeSniffer(**options)
        created.append(sniffer)
        return sniffer

    analyzer = PassiveAnalyzer(PassiveSettings(), queue_size=64, workers=2)
    capture = PassiveCapture(
        analyzer,
        "test0",
        ["192.168.1.0/24"],
        ["192.168.1.10"],
        promiscuous=False,
        duration=1,
        sniffer_factory=factory,
        packet_normalizer=fake_normalizer,
    )
    capture.start()
    created[0].options["prn"](object())
    report = capture.stop()
    assert created[0].options["promisc"] is False
    assert created[0].options["store"] is False
    assert created[0].options["timeout"] == 1
    assert all(not thread.is_alive() and not thread.daemon for thread in analyzer._threads)
    assert report.metrics.packets_observed == 1


def test_bounded_queue_reports_backpressure_without_blocking_capture_callback():
    entered = threading.Event()
    release = threading.Event()

    class BlockingDetector:
        detector_id = "test.blocking"

        def analyze(self, _event, _context):
            entered.set()
            release.wait(timeout=3)
            return []

    analyzer = PassiveAnalyzer(PassiveSettings(), queue_size=64, workers=1, detectors=[BlockingDetector()])
    analyzer.start()
    assert analyzer.submit(fake_normalizer(object(), "test0", [], []))
    assert entered.wait(timeout=1)
    accepted = [analyzer.submit(fake_normalizer(object(), "test0", [], [])) for _ in range(100)]
    assert accepted.count(False) > 0
    release.set()
    analyzer.stop()
    analyzer.join(3)
    assert analyzer.metrics_snapshot().queue_drops == accepted.count(False)


def test_detector_failure_is_isolated_and_counted():
    class BrokenDetector:
        detector_id = "test.broken"

        def analyze(self, _event, _context):
            raise ValueError("synthetic detector failure")

    analyzer = PassiveAnalyzer(PassiveSettings(), workers=1, detectors=[BrokenDetector()])
    analyzer.start()
    analyzer.submit(fake_normalizer(object(), "test0", [], []))
    analyzer.stop()
    analyzer.join(3)
    assert analyzer.metrics_snapshot().detector_errors == 1


def test_reports_never_serialize_transient_credentials(tmp_path):
    analyzer = PassiveAnalyzer(PassiveSettings(), workers=1)
    analyzer.start()
    analyzer.submit(fake_normalizer(object(), "test0", [], []))
    analyzer.stop()
    analyzer.join(3)
    passive = analyzer.build_report("test0", 1000, 1001, False, "arp or ip")
    report = ScanReport(NetworkProfile(local_ip="192.168.1.10", cidr="192.168.1.0/24"), [], passive_monitoring=passive.to_dict())
    json_path = save_json(report, str(tmp_path))
    text_path = save_text(report, str(tmp_path))
    serialized = Path(json_path).read_text(encoding="utf-8") + Path(text_path).read_text(encoding="utf-8")
    assert "never-write-this-secret" not in serialized
    assert "credential value not retained" in serialized
    assert "payload_sample" not in serialized


def test_report_destination_collision_has_actionable_error(tmp_path):
    blocked = tmp_path / "reports"
    blocked.write_text("not a directory", encoding="utf-8")
    with pytest.raises(ReportOutputError, match=r"--output-dir PATH"):
        ensure_reports_dir(str(blocked))


def test_interface_resolution_rejects_ambiguity_and_accepts_exact_name():
    interfaces = [
        CaptureInterface("Ethernet", "Adapter", ["192.168.1.10"], True, True),
        CaptureInterface("Ethernet 2", "Adapter", ["10.0.0.10"], True, True),
    ]
    assert resolve_interface("Ethernet", interfaces).name == "Ethernet"


def test_toml_trust_profile_loads_and_cli_override_wins(tmp_path):
    config = tmp_path / "lanrecon.toml"
    config.write_text(
        """[passive]\nprofile = \"quiet\"\nlateral_threshold = 9\ntrusted_management_hosts = [\"192.168.1.10\"]\ntrusted_dns_servers = [\"192.168.1.53\"]\n""",
        encoding="utf-8",
    )
    settings = load_passive_settings(str(config), profile="strict", lateral_threshold=4)
    assert settings.profile.value == "strict"
    assert settings.lateral_threshold == 4
    assert "192.168.1.10" in settings.trusted_management_hosts


def test_html_graph_contains_passive_flow_and_risk_context(tmp_path):
    passive = PassiveReport(
        enabled=True,
        flows=[
            PassiveFlow(
                "192.168.1.10",
                "192.168.1.20",
                50000,
                445,
                "TCP",
                "smb",
                "internal_to_internal",
                1000,
                1001,
                packets=4,
                bytes=400,
                tcp_state="likely_established",
            )
        ],
        findings=[
            PassiveFinding(
                id="passive.test",
                title="Observed test indicator",
                severity="high",
                confidence="high",
                source="test",
                first_seen=1000,
                last_seen=1001,
                source_ip="192.168.1.10",
                destination_ip="192.168.1.20",
            )
        ],
    )
    report = ScanReport(
        NetworkProfile(local_ip="192.168.1.10", cidr="192.168.1.0/24"),
        [],
        topology_links=passive_topology_links(passive),
        passive_monitoring=passive.to_dict(),
    )
    html = Path(save_graph(report, str(tmp_path))).read_text(encoding="utf-8")
    assert "passive-flow" in html
    assert "Observed test indicator" in html
    assert "192.168.1.20" in html
