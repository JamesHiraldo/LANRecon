import time

import pytest

from lanrecon_pro.passive.models import Direction
from lanrecon_pro.passive.protocol_parser import PacketParseError, classify_direction, normalize_packet


class Layer:
    def __init__(self, **values):
        self.__dict__.update(values)


class Packet:
    def __init__(self, layers, length=100, timestamp=None):
        self.layers = layers
        self.time = time.time() if timestamp is None else timestamp
        self.length = length

    def haslayer(self, name):
        return name in self.layers

    def __getitem__(self, name):
        return self.layers[name]

    def __len__(self):
        return self.length


def test_normalizes_ipv4_tcp_vlan_and_bounded_payload():
    packet = Packet(
        {
            "Ether": Layer(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb"),
            "Dot1Q": Layer(vlan=42),
            "IP": Layer(src="192.168.1.10", dst="192.168.1.20"),
            "TCP": Layer(sport=51000, dport=80, flags="PA"),
            "Raw": Layer(load=b"POST /login HTTP/1.1\r\n\r\npassword=do-not-retain" + b"x" * 1000),
        }
    )
    event = normalize_packet(packet, "Ethernet", ["192.168.1.0/24"], ["192.168.1.10"])
    assert event.application == "http"
    assert event.vlan_id == 42
    assert event.direction == Direction.LOCAL_TO_INTERNAL
    assert len(event.payload_sample) <= 768


def test_normalizes_ipv6_udp_multicast():
    packet = Packet(
        {
            "Ether": Layer(src="00:11:22:33:44:55", dst="33:33:00:00:00:fb"),
            "IPv6": Layer(src="fd00::10", dst="ff02::fb"),
            "UDP": Layer(sport=5353, dport=5353),
        }
    )
    event = normalize_packet(packet, "Ethernet", ["fd00::/64"], ["fd00::10"])
    assert event.application == "mdns"
    assert event.direction == Direction.MULTICAST


def test_normalizes_arp_reply_without_retaining_packet():
    packet = Packet(
        {
            "Ether": Layer(src="aa:bb:cc:dd:ee:ff", dst="00:11:22:33:44:55"),
            "ARP": Layer(op=2, psrc="192.168.1.1", pdst="192.168.1.10", hwsrc="aa:bb:cc:dd:ee:ff", hwdst="00:11:22:33:44:55"),
        }
    )
    event = normalize_packet(packet, "Ethernet", ["192.168.1.0/24"], ["192.168.1.10"])
    assert event.transport == "ARP"
    assert event.details["arp_operation_name"] == "reply"
    assert not hasattr(event, "packet")


def test_unknown_link_layer_packet_is_ignored_and_malformed_isolated():
    assert normalize_packet(Packet({"Ether": Layer()}), "x", ["10.0.0.0/8"], []) is None

    class BrokenPacket(Packet):
        def __len__(self):
            raise ValueError("bad packet")

    with pytest.raises(PacketParseError):
        normalize_packet(BrokenPacket({"IP": Layer(src="10.0.0.1", dst="10.0.0.2")}), "x", ["10.0.0.0/8"], [])


def test_direction_uses_only_authorized_cidr():
    assert classify_direction("10.0.0.1", "10.0.0.2", ["10.0.0.0/24"], []) == Direction.INTERNAL_TO_INTERNAL
    assert classify_direction("10.0.0.1", "8.8.8.8", ["10.0.0.0/24"], []) == Direction.INTERNAL_TO_EXTERNAL
    assert classify_direction("8.8.8.8", "10.0.0.2", ["10.0.0.0/24"], []) == Direction.EXTERNAL_TO_INTERNAL_VISIBLE
    assert classify_direction("172.16.0.2", "172.16.0.3", ["10.0.0.0/24"], []) == Direction.UNKNOWN


def test_tls_weak_cipher_is_only_marked_when_selected_in_server_hello():
    header = b"\x16\x03\x03\x00\x29"
    server_hello = b"\x02\x00\x00\x25\x03\x03" + (b"R" * 32) + b"\x00\x00\x0a"
    client_hello = b"\x01\x00\x00\x25\x03\x03" + (b"R" * 32) + b"\x00\x00\x0a"

    def parsed(payload):
        packet = Packet({
            "IP": Layer(src="192.168.1.20", dst="192.168.1.10"),
            "TCP": Layer(sport=443, dport=50000, flags="PA"),
            "Raw": Layer(load=payload),
        })
        return normalize_packet(packet, "Ethernet", ["192.168.1.0/24"], ["192.168.1.10"])

    assert parsed(header + server_hello).details["tls_selected_cipher"] == "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
    assert "tls_selected_cipher" not in parsed(header + client_hello).details
