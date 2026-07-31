from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from .models import PassiveProfile, PassiveSettings


class PassiveConfigurationError(ValueError):
    pass


def _string_set(section: dict[str, Any], key: str) -> set[str]:
    value = section.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise PassiveConfigurationError(f"passive.{key} must be an array of strings")
    return {item.strip() for item in value if item.strip()}


def load_passive_settings(path: str | None, **overrides: Any) -> PassiveSettings:
    section: dict[str, Any] = {}
    if path:
        config_path = Path(path)
        try:
            document = tomllib.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise PassiveConfigurationError(f"Could not read {config_path}: {exc}") from exc
        raw = document.get("passive", {})
        if not isinstance(raw, dict):
            raise PassiveConfigurationError("[passive] must be a TOML table")
        section = raw

    profile_name = str(overrides.get("profile") or section.get("profile", "balanced")).lower()
    try:
        profile = PassiveProfile(profile_name)
    except ValueError as exc:
        raise PassiveConfigurationError("passive profile must be quiet, balanced, or strict") from exc

    credential_override = overrides.get("credential_detection")
    credential_detection = section.get("credential_detection", True) if credential_override is None else credential_override
    if not isinstance(credential_detection, bool):
        raise PassiveConfigurationError("passive.credential_detection must be true or false")
    try:
        lateral_window = int(overrides.get("lateral_window") or section.get("lateral_window", 120))
        lateral_threshold = int(overrides.get("lateral_threshold") or section.get("lateral_threshold", 5))
        scan_threshold = int(overrides.get("scan_threshold") or section.get("scan_threshold", 12))
    except (TypeError, ValueError) as exc:
        raise PassiveConfigurationError("passive windows and thresholds must be integers") from exc
    settings = PassiveSettings(
        profile=profile,
        lateral_window=lateral_window,
        lateral_threshold=lateral_threshold,
        scan_threshold=scan_threshold,
        credential_detection=bool(credential_detection),
        trusted_management_hosts=_string_set(section, "trusted_management_hosts"),
        trusted_dns_servers=_string_set(section, "trusted_dns_servers"),
        ignored_hosts=_string_set(section, "ignored_hosts"),
        ignored_detectors=_string_set(section, "ignored_detectors"),
        gateway_ip=str(overrides.get("gateway_ip") or ""),
        gateway_mac=str(overrides.get("gateway_mac") or ""),
    )
    if settings.lateral_window < 10 or settings.lateral_window > 3600:
        raise PassiveConfigurationError("lateral window must be between 10 and 3600 seconds")
    if settings.lateral_threshold < 2 or settings.scan_threshold < 3:
        raise PassiveConfigurationError("passive thresholds are too small for safe operation")
    for value in settings.trusted_management_hosts | settings.trusted_dns_servers | settings.ignored_hosts:
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise PassiveConfigurationError(f"passive host entry is not an IP address: {value}") from exc
    return settings
