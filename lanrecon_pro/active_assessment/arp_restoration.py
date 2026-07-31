from __future__ import annotations

import json
import os
import signal
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

import psutil

from ..topology import neighbor_table
from .arp_models import ARPAssessmentAudit, ARPPreflightResult, ProcessResult, RestorationResult
from .arp_preflight import sha256_file
from .process_manager import ARPProcessManager


RECOVERY_STATE_FILENAME = ".lanrecon_arp_recovery.json"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def recovery_state_path(output_dir: str | Path) -> Path:
    return Path(output_dir) / RECOVERY_STATE_FILENAME


def write_recovery_state(path: str | Path, preflight: ARPPreflightResult, pid: int) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    state = {
        "schema_version": 2,
        "feature": "authorized_arp_assessment",
        "platform": preflight.platform_name,
        "tool_provider": preflight.request.tool_provider,
        "pid": int(pid),
        "tool_path": preflight.request.tool_path,
        "tool_sha256": preflight.tool_sha256,
        "interface": preflight.interface.name,
        "tool_interface": preflight.interface.tool_name,
        "target_ip": preflight.request.target_ip,
        "target_mac": preflight.target_mac,
        "gateway_ip": preflight.request.gateway_ip,
        "gateway_mac": preflight.gateway_mac,
        "started_at": utc_now(),
        "intended_duration_seconds": preflight.request.duration_seconds,
    }
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_text(json.dumps(state, indent=2), encoding="utf-8")
    try:
        temporary.chmod(0o600)
    except OSError:
        pass
    temporary.replace(destination)
    return destination


def load_recovery_state(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"no ARP recovery state exists at {source}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"ARP recovery state could not be read safely: {exc}") from exc
    required = {
        "feature",
        "pid",
        "tool_path",
        "tool_sha256",
        "interface",
        "target_ip",
        "target_mac",
        "gateway_ip",
        "gateway_mac",
    }
    if data.get("feature") != "authorized_arp_assessment" or not required.issubset(data):
        raise ValueError("ARP recovery state is incomplete or has an unexpected schema")
    try:
        schema_version = int(data.get("schema_version", 1))
    except (TypeError, ValueError) as exc:
        raise ValueError("ARP recovery state has an invalid schema version") from exc
    if schema_version >= 2 and not {"platform", "tool_provider"}.issubset(data):
        raise ValueError("ARP recovery state is missing its platform/provider identity")
    return data


def _mapping_matches(snapshot: Mapping[str, str], ip: str, expected_mac: str) -> bool:
    return snapshot.get(ip, "").replace("-", ":").casefold() == expected_mac.replace("-", ":").casefold()


def evaluate_restoration(
    preflight: ARPPreflightResult,
    process_result: ProcessResult,
    *,
    neighbor_reader: Callable[[], Mapping[str, str]] = neighbor_table,
) -> RestorationResult:
    combined = (process_result.stdout + "\n" + process_result.stderr).casefold()
    if preflight.request.tool_provider == "dsniff-linux":
        tool_reported = "cleaning up and re-arping targets" in combined and process_result.return_code == 0
    else:
        tool_reported = "unspoofing" in combined and "done" in combined
    try:
        snapshot = neighbor_reader()
    except Exception:
        snapshot = {}
    target_observed = _mapping_matches(snapshot, preflight.request.target_ip, preflight.target_mac)
    gateway_observed = _mapping_matches(snapshot, preflight.request.gateway_ip, preflight.gateway_mac)
    if tool_reported and not process_result.forced_termination:
        return RestorationResult(
            status="attempted",
            detail=(
                f"The {preflight.request.tool_provider} utility reported its corrective ARP shutdown sequence. The local cache was checked, "
                "but LANRecon cannot independently prove both remote caches were restored. Monitor connectivity "
                "and perform manual remediation if needed."
            ),
            target_mapping_observed=target_observed,
            gateway_mapping_observed=gateway_observed,
            tool_reported_unspoofing=True,
        )
    return RestorationResult(
        status="failed",
        detail=(
            "The utility's complete corrective shutdown sequence was not observed. Remote ARP restoration is "
            "unconfirmed; isolate the assessment host if necessary and refresh/clear ARP caches on the target "
            "and gateway under administrator control."
        ),
        target_mapping_observed=target_observed,
        gateway_mapping_observed=gateway_observed,
        tool_reported_unspoofing=tool_reported,
    )


def restore_only(
    path: str | Path,
    *,
    process_factory: Callable[[int], Any] = psutil.Process,
    neighbor_reader: Callable[[], Mapping[str, str]] = neighbor_table,
) -> RestorationResult:
    """Request cleanup from a still-running recorded utility; never starts spoofing."""
    state = load_recovery_state(path)
    try:
        platform_name = str(state.get("platform", "windows")).lower()
        tool_provider = str(state.get("tool_provider", "alandau-windows"))
        expected_provider = {"windows": "alandau-windows", "linux": "dsniff-linux"}.get(platform_name)
        if expected_provider is None or tool_provider != expected_provider:
            raise ValueError("recorded ARP platform/provider identity is unsupported or inconsistent; no signal was sent")
        process = process_factory(int(state["pid"]))
        running_path = Path(process.exe()).resolve()
        recorded_path = Path(str(state["tool_path"])).resolve()
        if running_path != recorded_path:
            raise ValueError("recorded PID now belongs to a different executable; no signal was sent")
        if sha256_file(running_path) != state["tool_sha256"]:
            raise ValueError("running executable hash differs from recovery state; no signal was sent")
        if not process.is_running():
            raise ValueError("the recorded ARP utility process is no longer running")
        graceful_signal = getattr(signal, "CTRL_C_EVENT", None) if platform_name == "windows" else signal.SIGINT
        if graceful_signal is None:
            raise ValueError("the recorded platform's graceful process signaling is unavailable")
        os.kill(int(state["pid"]), graceful_signal)
        try:
            process.wait(timeout=12)
        except psutil.TimeoutExpired:
            return RestorationResult(
                "failed",
                "The recorded utility did not exit after the graceful interrupt. No spoofing process was started; manual remediation is required.",
            )
    except (OSError, psutil.Error, ValueError) as exc:
        return RestorationResult(
            "failed",
            f"Recovery could not safely control the recorded process: {exc}. No spoofing process was started.",
        )
    snapshot = neighbor_reader()
    target_observed = _mapping_matches(snapshot, state["target_ip"], state["target_mac"])
    gateway_observed = _mapping_matches(snapshot, state["gateway_ip"], state["gateway_mac"])
    return RestorationResult(
        "attempted",
        "A graceful cleanup signal was delivered to the verified recorded utility. Remote cache restoration cannot be independently confirmed.",
        target_mapping_observed=target_observed,
        gateway_mapping_observed=gateway_observed,
        tool_reported_unspoofing=False,
    )


def save_audit_record(audit: ARPAssessmentAudit, output_dir: str | Path) -> Path:
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = destination / f"lanrecon_arp_audit_{stamp}.json"
    path.write_text(json.dumps(audit.to_dict(), indent=2), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path


def stop_manager_safely(manager: ARPProcessManager | None) -> None:
    if manager is not None:
        manager.stop()
