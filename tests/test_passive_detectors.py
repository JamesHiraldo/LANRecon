import json

from lanrecon_pro.passive.analyzer import PassiveAnalyzer
from lanrecon_pro.passive.correlator import ExpectedProbeRegistry
from lanrecon_pro.passive.detectors import (
    ARPAnomalyDetector,
    CredentialExposureDetector,
    DetectorContext,
    LateralMovementDetector,
    WeakProtocolDetector,
    apply_trust_policy,
)
from lanrecon_pro.passive.flow_tracker import FlowTracker
from lanrecon_pro.passive.models import Direction, PacketEvent, PassiveSettings


def event(now=1000.0, **overrides):
    values = dict(
        timestamp=now,
        interface="test0",
        src_ip="192.168.1.10",
        dst_ip="192.168.1.20",
        src_port=50000,
        dst_port=80,
        transport="TCP",
        application="http",
        packet_length=120,
        tcp_flags="PA",
        direction=Direction.INTERNAL_TO_INTERNAL,
    )
    values.update(overrides)
    return PacketEvent(**values)


def test_credential_detection_redacts_secret_and_avoids_word_only_false_positive():
    context = DetectorContext(FlowTracker(), PassiveSettings())
    detector = CredentialExposureDetector()
    finding = detector.analyze(event(payload_sample=b"POST /login HTTP/1.1\r\n\r\nusername=alice&password=hunter2"), context)[0]
    serialized = json.dumps(finding.to_dict()).lower()
    assert "hunter2" not in serialized
    assert "alice" not in serialized
    assert "not retained" in serialized
    assert detector.analyze(event(payload_sample=b"This password policy document is public."), context) == []


def test_smbv1_and_legacy_tls_are_evidence_specific():
    detector = WeakProtocolDetector()
    context = DetectorContext(FlowTracker(), PassiveSettings())
    smb = detector.analyze(event(application="smb1", dst_port=445, payload_sample=b"\xffSMB"), context)
    tls = detector.analyze(event(application="https", dst_port=443, details={"tls_record_version": "TLS1.0"}), context)
    assert smb[0].confidence == "high"
    assert "observed" in tls[0].evidence[0].lower()
    assert "not confirmed" in tls[0].evidence[0].lower()


def test_horizontal_admin_heuristic_never_claims_login_success():
    settings = PassiveSettings(lateral_threshold=3, lateral_window=60)
    tracker = FlowTracker()
    context = DetectorContext(tracker, settings)
    detector = LateralMovementDetector()
    findings = []
    for index in range(3):
        item = event(now=1000 + index, dst_ip=f"192.168.1.{30 + index}", dst_port=445, application="smb", tcp_flags="S")
        tracker.observe(item)
        findings.extend(detector.analyze(item, context))
    horizontal = next(item for item in findings if item.id == "passive.horizontal_admin_sweep")
    assert "does not establish" in horizontal.explanation.lower()
    assert "successful" not in horizontal.title.lower()


def test_expected_active_probe_is_tracked_but_suppressed_from_findings():
    registry = ExpectedProbeRegistry()
    registry.register("192.168.1.10", "192.168.1.20", "TCP", 23, 60, "socket-service-scan", now=1000)
    analyzer = PassiveAnalyzer(PassiveSettings(), workers=1, expected_probes=registry)
    analyzer.start()
    analyzer.submit(event(dst_port=23, application="telnet", timestamp=1010))
    analyzer.submit(event(src_ip="192.168.1.20", dst_ip="192.168.1.10", src_port=23, dst_port=50000, application="telnet", timestamp=1010.5))
    analyzer.stop()
    analyzer.join(3)
    report = analyzer.build_report("test0", 1000, 1011, False, "arp or ip")
    assert report.findings == []
    assert all(flow.self_generated for flow in report.flows)
    assert report.detector_statistics["SELF_GENERATED_SCAN_TRAFFIC"] == 2


def test_arp_mapping_change_is_cautious_and_deduplicated_by_analyzer():
    detector = ARPAnomalyDetector()
    context = DetectorContext(FlowTracker(), PassiveSettings(gateway_ip="192.168.1.1"))
    first = event(1000, transport="ARP", application="arp", src_ip="192.168.1.1", src_mac="aa:aa:aa:aa:aa:aa", dst_ip="192.168.1.10", details={"arp_operation": 2})
    changed = event(1001, transport="ARP", application="arp", src_ip="192.168.1.1", src_mac="bb:bb:bb:bb:bb:bb", dst_ip="192.168.1.10", details={"arp_operation": 2})
    assert detector.analyze(first, context) == []
    finding = detector.analyze(changed, context)[0]
    assert finding.id == "passive.gateway_mac_change"
    assert "does not claim" in finding.explanation.lower()


def test_trusted_management_host_only_downgrades_behavior_not_secret_evidence():
    settings = PassiveSettings(trusted_management_hosts={"192.168.1.10"})
    context = DetectorContext(FlowTracker(), settings)
    credential = CredentialExposureDetector().analyze(event(payload_sample=b"PASS sensitive-value"), context)[0]
    assert apply_trust_policy(credential, settings).severity == "high"

    credential.id = "passive.network_fanout"
    downgraded = apply_trust_policy(credential, settings)
    assert downgraded.severity == "medium"
    assert any("trusted management" in reason for reason in downgraded.severity_reasons)
