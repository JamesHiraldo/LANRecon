from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import ipaddress
import os
import platform
import socket
import stat
import struct
import tempfile
from pathlib import Path
from typing import Mapping

import psutil

from ..topology import neighbor_table
from .arp_models import ARPAssessmentRequest, ARPInterface, ARPPreflightResult
from .authorization import validate_authorization_reference


class ARPPreflightError(ValueError):
    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("ARP assessment preflight failed: " + "; ".join(errors))


def _path_is_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


SUPPORTED_PROVIDERS = {"alandau-windows": "windows", "dsniff-linux": "linux"}


def validate_tool_path(raw_path: str, provider: str, platform_name: str) -> Path:
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError("--arp-tool-provider must be alandau-windows or dsniff-linux")
    if not raw_path or any(char in raw_path for char in ("\x00", "\r", "\n")):
        raise ValueError("--arp-tool-path must be an explicitly supplied executable path")
    path = Path(raw_path).expanduser()
    if not path.is_absolute():
        raise ValueError("--arp-tool-path must be absolute")
    if raw_path.startswith(("\\\\", "//")):
        raise ValueError("network/UNC executable paths are not accepted")
    resolved = path.resolve(strict=False)
    if path.is_symlink():
        raise ValueError("symbolic-link executable paths are not accepted")
    if not resolved.is_file():
        raise ValueError("the supplied ARP utility does not exist or is not a regular file")
    if provider == "alandau-windows" and resolved.suffix.lower() != ".exe":
        raise ValueError("the alandau/arpspoof adapter requires a Windows .exe file")
    suspicious_roots = [Path(tempfile.gettempdir()).resolve()]
    for environment_name in ("TEMP", "TMP"):
        value = os.environ.get(environment_name)
        if value:
            suspicious_roots.append(Path(value).resolve())
    lowered_parts = {part.lower() for part in resolved.parts}
    if any(_path_is_within(resolved, root) for root in suspicious_roots) or lowered_parts.intersection(
        {"downloads", "attachments", "$recycle.bin"}
    ):
        raise ValueError(
            "refusing an executable from a temporary, download, attachment, or recycle location; "
            "move the verified binary to a dedicated access-controlled tools directory"
        )
    if provider == "dsniff-linux":
        if platform_name != "linux":
            raise ValueError("the dsniff-linux provider is supported only on Linux")
        if resolved.name != "arpspoof":
            raise ValueError("the dsniff-linux provider requires an executable named exactly 'arpspoof'")
        try:
            mode = resolved.stat().st_mode
        except OSError as exc:
            raise ValueError("the supplied Linux executable metadata could not be read") from exc
        if not mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH):
            raise ValueError("the supplied Linux dsniff arpspoof file is not executable")
        if mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ValueError("the supplied Linux executable is group/world writable")
        for parent in resolved.parents:
            try:
                parent_mode = parent.stat().st_mode
            except OSError as exc:
                raise ValueError("the Linux executable directory metadata could not be read") from exc
            if parent_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise ValueError(f"the Linux executable path includes a group/world-writable directory: {parent}")
    return resolved


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def pe_architecture(path: Path) -> str:
    try:
        with path.open("rb") as stream:
            if stream.read(2) != b"MZ":
                return "not-a-pe-file"
            stream.seek(0x3C)
            offset_raw = stream.read(4)
            if len(offset_raw) != 4:
                return "unknown"
            stream.seek(struct.unpack("<I", offset_raw)[0])
            if stream.read(4) != b"PE\x00\x00":
                return "not-a-pe-file"
            machine_raw = stream.read(2)
            if len(machine_raw) != 2:
                return "unknown"
            return {0x014C: "x86", 0x8664: "x64", 0xAA64: "arm64"}.get(
                struct.unpack("<H", machine_raw)[0], "unknown"
            )
    except OSError:
        return "unknown"


def elf_architecture(path: Path) -> str:
    try:
        with path.open("rb") as stream:
            header = stream.read(20)
        if len(header) < 20 or header[:4] != b"\x7fELF":
            return "not-an-elf-file"
        byte_order = "little" if header[5] == 1 else "big" if header[5] == 2 else "unknown"
        if byte_order == "unknown":
            return "unknown"
        machine = int.from_bytes(header[18:20], byte_order)
        return {0x03: "x86", 0x3E: "x64", 0x28: "arm", 0xB7: "arm64"}.get(machine, "unknown")
    except OSError:
        return "unknown"


def binary_architecture(path: Path, provider: str) -> str:
    return pe_architecture(path) if provider == "alandau-windows" else elf_architecture(path)


def process_architecture() -> str:
    machine = platform.machine().lower()
    if machine in {"amd64", "x86_64"}:
        return "x64"
    if machine in {"x86", "i386", "i686"}:
        return "x86"
    if machine in {"arm64", "aarch64"}:
        return "arm64"
    if machine.startswith("arm"):
        return "arm"
    return machine or "unknown"


def architectures_compatible(tool_arch: str, host_arch: str) -> bool:
    if tool_arch not in {"x86", "x64", "arm", "arm64"} or host_arch not in {"x86", "x64", "arm", "arm64"}:
        return False
    return tool_arch == host_arch or (tool_arch == "x86" and host_arch == "x64")


def file_version(path: Path) -> str:
    """Read Windows version resources without executing the supplied binary."""
    if platform.system().lower() != "windows":
        return "unavailable"
    try:
        version = ctypes.windll.version
        ignored = ctypes.c_uint(0)
        size = version.GetFileVersionInfoSizeW(str(path), ctypes.byref(ignored))
        if not size:
            return "unavailable"
        data = ctypes.create_string_buffer(size)
        if not version.GetFileVersionInfoW(str(path), 0, size, data):
            return "unavailable"
        pointer = ctypes.c_void_p()
        length = ctypes.c_uint(0)
        if not version.VerQueryValueW(data, "\\", ctypes.byref(pointer), ctypes.byref(length)):
            return "unavailable"
        # VS_FIXEDFILEINFO starts with a signature followed by struct/version fields.
        values = ctypes.cast(pointer, ctypes.POINTER(ctypes.c_uint32 * 13)).contents
        if values[0] != 0xFEEF04BD:
            return "unavailable"
        major, minor = values[2] >> 16, values[2] & 0xFFFF
        build, revision = values[3] >> 16, values[3] & 0xFFFF
        return f"{major}.{minor}.{build}.{revision}"
    except (AttributeError, OSError, ValueError):
        return "unavailable"


def is_administrator(platform_name: str | None = None) -> bool:
    system = (platform_name or platform.system()).lower()
    if system == "linux":
        return bool(hasattr(os, "geteuid") and os.geteuid() == 0)
    if system != "windows":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def npcap_available() -> bool:
    if platform.system().lower() != "windows":
        return False
    windows_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    directories = (
        windows_root / "System32" / "Npcap",
        windows_root / "SysWOW64" / "Npcap",
    )
    return any(
        (directory / "wpcap.dll").is_file() and (directory / "Packet.dll").is_file()
        for directory in directories
    )


def linux_capture_backend_available() -> bool:
    return bool(ctypes.util.find_library("pcap") and ctypes.util.find_library("net"))


def ip_forwarding_enabled(platform_name: str | None = None) -> bool | None:
    system = (platform_name or platform.system()).lower()
    if system == "linux":
        try:
            return Path("/proc/sys/net/ipv4/ip_forward").read_text(encoding="ascii").strip() == "1"
        except OSError:
            return None
    if system != "windows":
        return None
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        ) as key:
            return bool(int(winreg.QueryValueEx(key, "IPEnableRouter")[0]))
    except (ImportError, OSError, TypeError, ValueError):
        return None


def _windows_npf_name(friendly_name: str) -> str | None:
    """Map a Windows friendly adapter name to Npcap's NPF identifier read-only."""
    try:
        import winreg

        base = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
            index = 0
            while True:
                try:
                    guid = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                try:
                    with winreg.OpenKey(root, guid + r"\Connection") as connection:
                        name = str(winreg.QueryValueEx(connection, "Name")[0])
                    if name.casefold() == friendly_name.casefold():
                        normalized = guid if guid.startswith("{") else "{" + guid + "}"
                        return r"\Device\NPF_" + normalized
                except OSError:
                    continue
    except (ImportError, OSError):
        return None
    return None


def _friendly_name_for_npf(npf_name: str) -> str | None:
    marker = npf_name.upper().split("NPF_", 1)
    if len(marker) != 2:
        return None
    wanted = marker[1].strip("{}").casefold()
    try:
        import winreg

        base = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
            index = 0
            while True:
                try:
                    guid = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                if guid.strip("{}").casefold() != wanted:
                    continue
                with winreg.OpenKey(root, guid + r"\Connection") as connection:
                    return str(winreg.QueryValueEx(connection, "Name")[0])
    except (ImportError, OSError):
        return None
    return None


def resolve_interface(requested: str, platform_name: str | None = None) -> ARPInterface:
    system = (platform_name or platform.system()).lower()
    if not requested or any(char in requested for char in ("\x00", "\r", "\n")):
        raise ValueError("an exact network interface name is required")
    if system == "windows" and requested.isdecimal():
        raise ValueError("numeric arpspoof interface indexes are unstable; use a friendly name or exact NPF identifier")
    friendly = (
        _friendly_name_for_npf(requested)
        if system == "windows" and requested.lower().startswith(r"\device\npf_")
        else requested
    )
    if not friendly:
        raise ValueError("the NPF interface could not be mapped to a Windows adapter")
    names = [name for name in psutil.net_if_addrs() if name.casefold() == friendly.casefold()]
    if len(names) != 1:
        raise ValueError("the selected interface does not exist or is ambiguous")
    name = names[0]
    stats = psutil.net_if_stats().get(name)
    if stats is None or not stats.isup:
        raise ValueError("the selected interface is not up")
    ipv4 = [address for address in psutil.net_if_addrs()[name] if address.family == socket.AF_INET]
    ipv4 = [address for address in ipv4 if not address.address.startswith("127.") and address.netmask]
    if len(ipv4) != 1:
        raise ValueError("the selected interface must have exactly one usable IPv4 address")
    mac = next(
        (address.address for address in psutil.net_if_addrs()[name] if address.family == psutil.AF_LINK),
        "unknown",
    )
    tool_name = (
        requested if requested.lower().startswith(r"\device\npf_") else _windows_npf_name(name)
    ) if system == "windows" else name
    if not tool_name:
        raise ValueError("could not map the selected Windows interface to an Npcap NPF identifier")
    lowered = name.casefold()
    if any(marker in lowered for marker in ("vpn", "tunnel", "wireguard", "tap", "tun")):
        raise ValueError("VPN/tunnel interfaces are not supported by the initial ARP assessment implementation")
    return ARPInterface(name, tool_name, ipv4[0].address, ipv4[0].netmask, mac, True)


def _parse_exact_private_ipv4(value: str, label: str) -> ipaddress.IPv4Address:
    if not value or "/" in value or value.casefold() in {"all", "any", "*", "broadcast"}:
        raise ValueError(f"{label} must be exactly one IPv4 address, not a name, range, wildcard, or CIDR")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"{label} must be exactly one IPv4 address") from exc
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError(f"{label} must be IPv4; IPv6/NDP spoofing is not supported")
    if not address.is_private or address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
        raise ValueError(f"{label} must be a private, non-loopback, non-link-local unicast address")
    return address


def _valid_unicast_mac(value: str) -> bool:
    normalized = value.replace("-", ":").lower()
    parts = normalized.split(":")
    if len(parts) != 6:
        return False
    try:
        numbers = [int(part, 16) for part in parts]
    except ValueError:
        return False
    return not (numbers[0] & 1) and any(numbers) and normalized != "ff:ff:ff:ff:ff:ff"


def run_preflight(
    request: ARPAssessmentRequest,
    *,
    platform_name: str | None = None,
    administrator: bool | None = None,
    capture_driver_available: bool | None = None,
    selected_interface: ARPInterface | None = None,
    neighbors: Mapping[str, str] | None = None,
    forwarding_enabled: bool | None = None,
) -> ARPPreflightResult:
    errors: list[str] = []
    system = (platform_name or platform.system()).lower()
    expected_platform = SUPPORTED_PROVIDERS.get(request.tool_provider)
    if system not in {"windows", "linux"}:
        errors.append("the authorized ARP assessment supports Windows and Linux only; normal LANRecon commands remain available")
    if expected_platform is None:
        errors.append("--arp-tool-provider must explicitly select alandau-windows or dsniff-linux")
    elif expected_platform != system:
        errors.append(f"provider {request.tool_provider!r} is for {expected_platform}, not {system}")
    if (
        isinstance(request.duration_seconds, bool)
        or not isinstance(request.duration_seconds, int)
        or not 5 <= request.duration_seconds <= 900
    ):
        errors.append("--arp-duration must be between 5 and 900 seconds; there is no unlimited mode")
    try:
        request.authorization_reference = validate_authorization_reference(request.authorization_reference)
    except ValueError as exc:
        errors.append(str(exc))

    try:
        target = _parse_exact_private_ipv4(request.target_ip, "target")
    except ValueError as exc:
        errors.append(str(exc))
        target = None
    try:
        gateway = _parse_exact_private_ipv4(request.gateway_ip, "gateway")
    except ValueError as exc:
        errors.append(str(exc))
        gateway = None

    try:
        tool_path = validate_tool_path(request.tool_path, request.tool_provider, system)
        request.tool_path = str(tool_path)
    except ValueError as exc:
        errors.append(str(exc))
        tool_path = None
    try:
        interface = selected_interface or resolve_interface(request.interface, system)
    except ValueError as exc:
        errors.append(str(exc))
        interface = None

    admin_ok = is_administrator(system) if administrator is None else administrator
    if not admin_ok:
        privilege = "Administrator privileges" if system == "windows" else "root privileges (effective UID 0)"
        errors.append(f"{privilege} are required for authorized ARP packet injection")
    capture_backend = "Npcap" if system == "windows" else "libpcap/libnet"
    if capture_driver_available is None:
        driver_ok = npcap_available() if system == "windows" else linux_capture_backend_available()
    else:
        driver_ok = capture_driver_available
    if not driver_ok:
        if system == "windows":
            errors.append("Npcap was not detected; install/repair Npcap separately before using this mode")
        else:
            errors.append("libpcap/libnet were not detected; install the distro's dsniff runtime dependencies separately")

    local_network = None
    if interface is not None:
        try:
            local_network = ipaddress.IPv4Network(
                f"{interface.ipv4_address}/{interface.netmask}", strict=False
            )
        except ValueError:
            errors.append("the selected interface has an invalid IPv4 address or netmask")
    if local_network and target and gateway:
        local = ipaddress.IPv4Address(interface.ipv4_address)
        for address, label in ((target, "target"), (gateway, "gateway")):
            if address not in local_network:
                errors.append(f"{label} {address} is off-link for selected interface network {local_network}")
            if address in {local_network.network_address, local_network.broadcast_address}:
                errors.append(f"{label} cannot be the network or broadcast address")
            if address == local:
                errors.append(f"{label} cannot be the local LANRecon host")
        if target == gateway:
            errors.append("target and gateway must be different IPv4 addresses")

    snapshot = dict(neighbors) if neighbors is not None else neighbor_table()
    target_mac = snapshot.get(str(target), "") if target else ""
    gateway_mac = snapshot.get(str(gateway), "") if gateway else ""
    if target and not _valid_unicast_mac(target_mac):
        errors.append("the original target MAC mapping is unavailable; verify the device is local/reachable and populate the neighbor cache")
    if gateway and not _valid_unicast_mac(gateway_mac):
        errors.append("the original gateway MAC mapping is unavailable; verify the gateway is local/reachable and populate the neighbor cache")

    tool_arch = binary_architecture(tool_path, request.tool_provider) if tool_path else "unknown"
    host_arch = process_architecture()
    if tool_path and not architectures_compatible(tool_arch, host_arch):
        errors.append(f"tool architecture {tool_arch!r} is not compatible with this {host_arch!r} process")
    forwarding = ip_forwarding_enabled(system) if forwarding_enabled is None else forwarding_enabled
    forwarding_required = system == "linux" and request.tool_provider == "dsniff-linux"
    if forwarding_required and forwarding is not True:
        errors.append(
            "Linux IPv4 forwarding must already be enabled before dsniff arpspoof can run; "
            "LANRecon will not change sysctl or firewall state"
        )
    if errors:
        raise ARPPreflightError(errors)

    warnings = [
        "The selected external utility actively changes remote ARP caches and can interrupt connectivity.",
        f"LANRecon will not modify {system} forwarding, routes, firewall, interfaces, DNS, or proxy settings.",
        "Corrective ARP messages are attempted on graceful shutdown, but remote cache restoration cannot be guaranteed.",
        "Perform --arp-dry-run before each active assessment.",
    ]
    if system == "windows":
        warnings.append(
            "The alandau utility documents internal traffic forwarding; Windows IP forwarding is not required by this adapter."
        )
    else:
        warnings.append(
            "dsniff requires Linux IPv4 forwarding, which preflight observed as already enabled; LANRecon will not alter it."
        )
    if request.pcap_path:
        warnings.append(
            "The explicitly requested PCAP may contain sensitive or regulated traffic; protect and delete it according to policy."
        )
    return ARPPreflightResult(
        request=request,
        interface=interface,
        local_network=str(local_network),
        target_mac=target_mac.replace("-", ":").lower(),
        gateway_mac=gateway_mac.replace("-", ":").lower(),
        tool_sha256=sha256_file(tool_path),
        tool_version=file_version(tool_path) if system == "windows" else "not executed during preflight",
        tool_architecture=tool_arch,
        process_architecture=host_arch,
        platform_name=system,
        capture_backend=capture_backend,
        capture_driver_available=driver_ok,
        os_ip_forwarding_enabled=forwarding,
        forwarding_required=forwarding_required,
        warnings=warnings,
    )
