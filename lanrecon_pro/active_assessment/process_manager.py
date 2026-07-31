from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import IO, Any

import psutil

from .arp_models import ProcessResult


class DuplicateAssessmentError(RuntimeError):
    pass


class _BoundedTextBuffer:
    def __init__(self, max_characters: int = 65_536) -> None:
        self.max_characters = max(1024, max_characters)
        self._chunks: deque[str] = deque()
        self._length = 0
        self._lock = threading.Lock()

    def append(self, value: str) -> None:
        with self._lock:
            self._chunks.append(value)
            self._length += len(value)
            while self._length > self.max_characters and self._chunks:
                self._length -= len(self._chunks.popleft())

    def value(self) -> str:
        with self._lock:
            return "".join(self._chunks)


class ARPProcessManager:
    """Dedicated, bounded supervisor for one explicitly authorized child process."""

    _process_guard = threading.Lock()
    _active_manager: "ARPProcessManager | None" = None

    def __init__(
        self,
        lock_path: str | Path,
        *,
        popen_factory: Callable[..., Any] = subprocess.Popen,
        output_limit: int = 65_536,
        platform_name: str | None = None,
    ) -> None:
        self.lock_path = Path(lock_path)
        self.popen_factory = popen_factory
        self.platform_name = (platform_name or ("windows" if os.name == "nt" else "linux")).lower()
        self.process: Any | None = None
        self.argv: list[str] = []
        self.stdout_buffer = _BoundedTextBuffer(output_limit)
        self.stderr_buffer = _BoundedTextBuffer(output_limit)
        self._reader_threads: list[threading.Thread] = []
        self._stop_lock = threading.Lock()
        self._stopped = False
        self._lock_owned = False
        self.graceful_stop_requested = False
        self.forced_termination = False

    @property
    def pid(self) -> int | None:
        return int(self.process.pid) if self.process is not None and getattr(self.process, "pid", None) else None

    def _acquire_lock(self) -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        if self.lock_path.exists():
            try:
                existing_pid = int(self.lock_path.read_text(encoding="utf-8").strip())
            except (OSError, ValueError):
                existing_pid = 0
            if existing_pid and psutil.pid_exists(existing_pid):
                raise DuplicateAssessmentError(f"another ARP assessment is already recorded with PID {existing_pid}")
            self.lock_path.unlink(missing_ok=True)
        try:
            descriptor = os.open(self.lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            raise DuplicateAssessmentError("another ARP assessment acquired the process lock") from exc
        os.close(descriptor)
        self._lock_owned = True

    def _release_lock(self) -> None:
        if self._lock_owned:
            self.lock_path.unlink(missing_ok=True)
            self._lock_owned = False

    def _read_stream(self, stream: IO[str] | None, buffer: _BoundedTextBuffer) -> None:
        if stream is None:
            return
        try:
            while True:
                chunk = stream.read(1024)
                if not chunk:
                    return
                buffer.append(chunk)
        except (OSError, ValueError):
            return

    def start(self, argv: Sequence[str]) -> int:
        if not argv or not all(isinstance(value, str) and "\x00" not in value for value in argv):
            raise ValueError("process arguments must be a non-empty structured string list")
        with self._process_guard:
            if self.__class__._active_manager is not None:
                raise DuplicateAssessmentError("an ARP assessment is already active in this LANRecon process")
            self._acquire_lock()
            self.__class__._active_manager = self
        self.argv = list(argv)
        is_windows = self.platform_name == "windows"
        creation_flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if is_windows else 0
        try:
            self.process = self.popen_factory(
                self.argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=creation_flags,
                start_new_session=not is_windows,
            )
            self.lock_path.write_text(str(self.process.pid), encoding="utf-8")
        except Exception:
            if self.process is not None and self.process.poll() is None:
                try:
                    self.process.terminate()
                    self.process.wait(timeout=3.0)
                except (OSError, subprocess.TimeoutExpired):
                    try:
                        self.process.kill()
                    except OSError:
                        pass
            self._clear_active()
            raise
        self._reader_threads = [
            threading.Thread(
                target=self._read_stream,
                args=(self.process.stdout, self.stdout_buffer),
                name="lanrecon-arp-stdout",
                daemon=True,
            ),
            threading.Thread(
                target=self._read_stream,
                args=(self.process.stderr, self.stderr_buffer),
                name="lanrecon-arp-stderr",
                daemon=True,
            ),
        ]
        for thread in self._reader_threads:
            thread.start()
        return int(self.process.pid)

    def wait(
        self,
        duration_seconds: int,
        *,
        stop_requested: Callable[[], bool] | None = None,
        interface_available: Callable[[], bool] | None = None,
        heartbeat: Callable[[int], None] | None = None,
        before_stop: Callable[[], None] | None = None,
    ) -> ProcessResult:
        if self.process is None:
            raise RuntimeError("the ARP assessment process has not been started")
        deadline = time.monotonic() + duration_seconds
        reason = "duration_expired"
        last_remaining: int | None = None
        try:
            while True:
                code = self.process.poll()
                if code is not None:
                    reason = "external_process_exited" if code == 0 else "external_process_failed"
                    break
                if stop_requested and stop_requested():
                    reason = "emergency_stop"
                    break
                if interface_available and not interface_available():
                    reason = "interface_lost"
                    break
                remaining = max(0, int(deadline - time.monotonic() + 0.999))
                if heartbeat and remaining != last_remaining:
                    heartbeat(remaining)
                    last_remaining = remaining
                if time.monotonic() >= deadline:
                    reason = "duration_expired"
                    break
                time.sleep(0.1)
        except KeyboardInterrupt:
            reason = "operator_interrupt"
        if before_stop:
            before_stop()
        self.stop()
        return ProcessResult(
            termination_reason=reason,
            return_code=self.process.poll(),
            stdout=self.stdout_buffer.value(),
            stderr=self.stderr_buffer.value(),
            graceful_stop_requested=self.graceful_stop_requested,
            forced_termination=self.forced_termination,
        )

    def stop(self, graceful_timeout: float = 12.0) -> None:
        """Idempotently request the utility's graceful corrective shutdown path."""
        with self._stop_lock:
            if self._stopped:
                return
            self._stopped = True
            process = self.process
            if process is None:
                self._clear_active()
                return
            if process.poll() is None:
                self.graceful_stop_requested = True
                try:
                    graceful_signal = getattr(signal, "CTRL_C_EVENT") if self.platform_name == "windows" else signal.SIGINT
                    process.send_signal(graceful_signal)
                    process.wait(timeout=graceful_timeout)
                except (AttributeError, OSError, subprocess.TimeoutExpired):
                    self.forced_termination = True
                    try:
                        process.terminate()
                        process.wait(timeout=3.0)
                    except (OSError, subprocess.TimeoutExpired):
                        try:
                            process.kill()
                            process.wait(timeout=2.0)
                        except (OSError, subprocess.TimeoutExpired):
                            pass
            for thread in self._reader_threads:
                thread.join(timeout=1.0)
            self._clear_active()

    def _clear_active(self) -> None:
        with self._process_guard:
            if self.__class__._active_manager is self:
                self.__class__._active_manager = None
            self._release_lock()

    def __enter__(self) -> "ARPProcessManager":
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()
