from __future__ import annotations

from .arp_models import ARPPreflightResult


def build_arpspoof_argv(preflight: ARPPreflightResult) -> list[str]:
    """Build the selected provider's fixed, single-target argv without a shell."""
    if preflight.request.tool_provider == "alandau-windows":
        return [
            preflight.request.tool_path,
            "-i",
            preflight.interface.tool_name,
            preflight.request.target_ip,
            preflight.request.gateway_ip,
        ]
    if preflight.request.tool_provider == "dsniff-linux":
        return [
            preflight.request.tool_path,
            "-i",
            preflight.interface.tool_name,
            "-c",
            "own",
            "-t",
            preflight.request.target_ip,
            "-r",
            preflight.request.gateway_ip,
        ]
    raise ValueError(f"unsupported ARP tool provider: {preflight.request.tool_provider}")
