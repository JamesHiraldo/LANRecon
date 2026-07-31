from __future__ import annotations

from .arp_models import ARPPreflightResult


def build_arpspoof_argv(preflight: ARPPreflightResult) -> list[str]:
    """Build the only supported command shape without invoking a shell.

    No `--oneway` mode is used: the utility must retain its documented
    bidirectional forwarding and corrective shutdown behavior.
    """
    return [
        preflight.request.tool_path,
        "-i",
        preflight.interface.tool_name,
        preflight.request.target_ip,
        preflight.request.gateway_ip,
    ]
