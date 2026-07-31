from __future__ import annotations

import logging
import os
import platform
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

import psutil

from .analyzer import PassiveAnalyzer
from .models import CaptureInterface, PassiveReport
from .protocol_parser import PacketParseError, normalize_packet


LOGGER = logging.getLogger(__name__)
DEFAULT_CAPTURE_FILTER = "arp or ip or ip6"


class CaptureUnavailable(RuntimeError):
    pass


def scapy_available() -> bool:
    try:
        import scapy.all  # noqa: F401
    except (ImportError, OSError, RuntimeError):
        return False
    return True


def _scapy_interfaces() -> dict[str, dict[str, Any]]:
    try:
        from scapy.all import get_if_list

        names = {str(name): {"name": str(name)} for name in get_if_list()}
        if platform.system() == "Windows":
            try:
                from scapy.arch.windows import get_windows_if_list

                for item in get_windows_if_list():
                    for candidate in (item.get("name"), item.get("description"), item.get("guid")):
                        if candidate:
                            names[str(candidate)] = item
            except (ImportError, OSError, RuntimeError):
                pass
        return names
    except (ImportError, OSError, RuntimeError):
        return {}


def list_capture_interfaces() -> list[CaptureInterface]:
    addresses = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    scapy_interfaces = _scapy_interfaces() if scapy_available() else {}
    result: list[CaptureInterface] = []
    names = set(addresses) | set(scapy_interfaces)
    for name in sorted(names, key=str.casefold):
        scapy_info = scapy_interfaces.get(name, {})
        values = []
        for entry in addresses.get(name, []):
            address = str(getattr(entry, "address", "") or "")
            if address and address not in values:
                values.append(address)
        for address in scapy_info.get("ips", []) or []:
            if address and str(address) not in values:
                values.append(str(address))
        description = str(scapy_info.get("description") or scapy_info.get("name") or name)
        result.append(
            CaptureInterface(
                name=name,
                description=description,
                addresses=values,
                is_up=bool(getattr(stats.get(name), "isup", False)),
                capture_capable=name in scapy_interfaces if scapy_interfaces else None,
            )
        )
    return result


def resolve_interface(requested: str, available: Iterable[CaptureInterface] | None = None) -> CaptureInterface:
    choices = list(available if available is not None else list_capture_interfaces())
    exact = [item for item in choices if item.name == requested]
    if len(exact) == 1:
        return exact[0]
    folded = [item for item in choices if item.name.casefold() == requested.casefold() or item.description.casefold() == requested.casefold()]
    if len(folded) == 1:
        return folded[0]
    if len(folded) > 1:
        raise CaptureUnavailable(f"Interface name is ambiguous: {requested}")
    raise CaptureUnavailable(f"Capture interface was not found: {requested}. Use --list-interfaces.")


def capture_prerequisite_message() -> str:
    return (
        "Live sniffing requires the optional capture dependency. Install it with "
        "'python -m pip install \"lanrecon-pro[capture]\"' (or 'python -m pip install -e \".[capture]\"' from the repository). "
        "Windows also requires Npcap; Linux/macOS capture generally requires root or packet-capture capabilities."
    )


class PassiveCapture:
    def __init__(
        self,
        analyzer: PassiveAnalyzer,
        interface: str,
        authorized_networks: Iterable[str],
        local_ips: Iterable[str],
        capture_filter: str = DEFAULT_CAPTURE_FILTER,
        promiscuous: bool = False,
        max_packets: int = 100_000,
        duration: float | None = 60.0,
        save_pcap: str | None = None,
        sniffer_factory: Callable[..., Any] | None = None,
        packet_normalizer: Callable[..., Any] = normalize_packet,
    ) -> None:
        self.analyzer = analyzer
        self.interface = interface
        self.authorized_networks = tuple(authorized_networks)
        self.local_ips = tuple(local_ips)
        self.capture_filter = capture_filter or DEFAULT_CAPTURE_FILTER
        self.promiscuous = bool(promiscuous)
        self.max_packets = max(1, min(int(max_packets), 2_000_000))
        self.duration = None if duration is None or duration <= 0 else float(duration)
        self.save_pcap = save_pcap
        self.sniffer_factory = sniffer_factory
        self.packet_normalizer = packet_normalizer
        self.started_at = 0.0
        self.ended_at = 0.0
        self._sniffer: Any | None = None
        self._packet_count = 0
        self._count_lock = threading.Lock()
        self.reached_packet_limit = threading.Event()
        self._capture_started = threading.Event()
        self._warnings: list[str] = []

    def _callback(self, packet: Any) -> None:
        self.analyzer.note_observed()
        with self._count_lock:
            self._packet_count += 1
            if self._packet_count > self.max_packets:
                self.reached_packet_limit.set()
                self.analyzer.note_ignored()
                return
            if self._packet_count == self.max_packets:
                self.reached_packet_limit.set()
        try:
            event = self.packet_normalizer(
                packet,
                interface=self.interface,
                authorized_networks=self.authorized_networks,
                local_ips=self.local_ips,
            )
        except PacketParseError:
            self.analyzer.note_parser_error()
            return
        except Exception as exc:
            LOGGER.debug("Unexpected packet normalization failure: %s", exc)
            self.analyzer.note_parser_error()
            return
        if event is None:
            self.analyzer.note_ignored()
            return
        self.analyzer.submit(event)

    def _stop_filter(self, _packet: Any) -> bool:
        return self.reached_packet_limit.is_set()

    def start(self) -> None:
        if self._sniffer is not None:
            return
        if self.sniffer_factory is None:
            if not scapy_available():
                raise CaptureUnavailable(capture_prerequisite_message())
            try:
                from scapy.all import AsyncSniffer

                factory = AsyncSniffer
            except ImportError as exc:
                raise CaptureUnavailable(capture_prerequisite_message()) from exc
        else:
            factory = self.sniffer_factory
        self.analyzer.start()
        self.started_at = time.time()
        try:
            options = dict(
                iface=self.interface,
                filter=self.capture_filter,
                prn=self._callback,
                store=bool(self.save_pcap),
                promisc=self.promiscuous,
                stop_filter=self._stop_filter,
                started_callback=self._capture_started.set,
            )
            if self.duration is not None:
                options["timeout"] = self.duration
            self._sniffer = factory(**options)
            self._sniffer.start()
            if not self._capture_started.wait(timeout=2.0):
                startup_error = getattr(self._sniffer, "exception", None)
                if startup_error is not None or not getattr(self._sniffer, "running", False):
                    raise CaptureUnavailable(self._friendly_error(startup_error or RuntimeError("capture thread exited during startup")))
        except CaptureUnavailable:
            self.analyzer.stop()
            self.analyzer.join(timeout=5.0)
            self._sniffer = None
            raise
        except Exception as exc:
            self.analyzer.stop()
            self.analyzer.join(timeout=5.0)
            self._sniffer = None
            raise CaptureUnavailable(self._friendly_error(exc)) from exc

    def _friendly_error(self, exc: BaseException) -> str:
        system = platform.system()
        hint = ""
        if system == "Windows":
            hint = " Confirm Npcap is installed, the selected adapter exists, and this terminal has capture permission."
        elif system in {"Linux", "Darwin"}:
            hint = " Run with appropriate packet-capture capability/privilege and verify the interface name."
        return f"Could not start passive capture on '{self.interface}': {exc}.{hint} No system settings were changed."

    @property
    def running(self) -> bool:
        return bool(self._sniffer is not None and getattr(self._sniffer, "running", True))

    def stop(self) -> PassiveReport:
        if self._sniffer is None:
            raise CaptureUnavailable("Passive capture was not started")
        try:
            if getattr(self._sniffer, "running", False):
                self._sniffer.stop(join=True)
            elif hasattr(self._sniffer, "join"):
                self._sniffer.join()
        except Exception as exc:
            self._warnings.append(self._friendly_error(exc))
        thread_error = getattr(self._sniffer, "exception", None)
        if thread_error is not None:
            self._warnings.append(self._friendly_error(thread_error))
        stopped_at = time.time()
        self.ended_at = min(stopped_at, self.started_at + self.duration) if self.duration is not None else stopped_at
        if self.save_pcap:
            try:
                from scapy.all import wrpcap

                path = Path(self.save_pcap).expanduser()
                path.parent.mkdir(parents=True, exist_ok=True)
                wrpcap(str(path), list(getattr(self._sniffer, "results", []) or []))
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
                self._warnings.append(f"Full packet capture was explicitly saved to {path}; protect it as sensitive data.")
            except (ImportError, OSError, RuntimeError, ValueError) as exc:
                self._warnings.append(f"Could not save the explicitly requested PCAP: {exc}")
        self.analyzer.stop()
        self.analyzer.join(timeout=10.0)
        return self.analyzer.build_report(
            interface=self.interface,
            started_at=self.started_at,
            ended_at=self.ended_at,
            promiscuous=self.promiscuous,
            capture_filter=self.capture_filter,
            warnings=self._warnings,
        )

    def abort(self) -> None:
        if self._sniffer is not None:
            try:
                if getattr(self._sniffer, "running", False):
                    self._sniffer.stop(join=True)
            except Exception:
                LOGGER.debug("Passive sniffer abort raised", exc_info=True)
        self.analyzer.stop()
        try:
            self.analyzer.join(timeout=5.0)
        except TimeoutError:
            LOGGER.warning("Passive analyzer did not stop within the abort timeout")
