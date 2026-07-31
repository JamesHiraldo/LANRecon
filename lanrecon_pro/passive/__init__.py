"""Opt-in passive monitoring for authorized LAN visibility.

Scapy is deliberately not imported at package import time. Ordinary LANRecon
installs therefore keep working when the optional ``capture`` extra is absent.
"""

from .models import (
    CaptureInterface,
    Direction,
    PacketEvent,
    PassiveFinding,
    PassiveMetrics,
    PassiveProfile,
    PassiveReport,
)
from .detectors import register_passive_detector

__all__ = [
    "CaptureInterface",
    "Direction",
    "PacketEvent",
    "PassiveFinding",
    "PassiveMetrics",
    "PassiveProfile",
    "PassiveReport",
    "register_passive_detector",
]
