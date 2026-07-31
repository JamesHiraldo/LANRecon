from __future__ import annotations

import re
from collections.abc import Callable


EXACT_AUTHORIZATION_PHRASE = "I HAVE EXPLICIT AUTHORIZATION"
AUTHORIZATION_WARNING = """AUTHORIZED ARP INTERCEPTION WARNING

This mode sends forged ARP messages and may redirect network traffic through
this computer. It is an active man-in-the-middle assessment technique, not
passive packet monitoring.

Improper use can interrupt connectivity, expose private communications, and
violate laws or organizational policy. Continue only when you own the network
or have explicit written authorization covering the selected device, gateway,
capture method, and assessment period."""

ACKNOWLEDGEMENTS = (
    "I am authorized to assess this network.",
    "I am authorized to redirect traffic for the selected device.",
    "I understand this may interrupt the device's connectivity.",
    "I understand captured traffic may contain sensitive data.",
    "I understand I am responsible for complying with applicable law and policy.",
)


def validate_authorization_reference(value: str) -> str:
    reference = value.strip()
    if not reference:
        raise ValueError("an authorization reference or ticket identifier is required")
    if len(reference) > 128:
        raise ValueError("authorization reference must be at most 128 characters")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/#@+ -]*", reference):
        raise ValueError("authorization reference contains unsupported characters")
    return reference


def exact_phrase_confirmed(value: str) -> bool:
    return value == EXACT_AUTHORIZATION_PHRASE


def validate_unattended_authorization(
    *,
    mode_enabled: bool,
    tool_provider: str,
    authorization_reference: str,
    target_ip: str,
    gateway_ip: str,
    interface: str,
    duration_seconds: int | None,
    acknowledge_disruption: bool,
    acknowledge_sensitive_data: bool,
) -> None:
    missing: list[str] = []
    if not mode_enabled:
        missing.append("--authorized-arp-assessment")
    if not tool_provider:
        missing.append("--arp-tool-provider")
    for value, flag in (
        (authorization_reference, "--arp-authorization-reference"),
        (target_ip, "--arp-target"),
        (gateway_ip, "--arp-gateway"),
        (interface, "--arp-interface"),
    ):
        if not value:
            missing.append(flag)
    if duration_seconds is None:
        missing.append("--arp-duration")
    if not acknowledge_disruption:
        missing.append("--arp-acknowledge-disruption")
    if not acknowledge_sensitive_data:
        missing.append("--arp-acknowledge-sensitive-data")
    if missing:
        raise ValueError("unattended authorization requires: " + ", ".join(missing))
    if tool_provider not in {"alandau-windows", "dsniff-linux"}:
        raise ValueError("--arp-tool-provider must be alandau-windows or dsniff-linux")
    validate_authorization_reference(authorization_reference)


def interactive_authorization(
    confirm: Callable[[str], bool],
    prompt: Callable[[str], str],
) -> bool:
    """Require every acknowledgement and the exact phrase; flags cannot bypass this."""
    for acknowledgement in ACKNOWLEDGEMENTS:
        if not confirm(acknowledgement):
            return False
    return exact_phrase_confirmed(prompt(f"Type exactly: {EXACT_AUTHORIZATION_PHRASE}"))
