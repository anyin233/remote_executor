"""Subprocess execution with stream capture and cancel support.

The executor wraps a single shell payload (the bash ``-c`` argument) and
exposes:

- ``start()``: spawn in its own process group
- ``drain_log(stream)``: get bytes accumulated since last drain
- ``request_cancel(grace)``: SIGTERM, then SIGKILL after ``grace`` seconds
- ``wait(timeout)``: block for exit; raises ``TimeoutError`` on timeout
- ``stdout`` / ``stderr``: total bytes captured so far

Stdout and stderr are captured concurrently via two reader threads. The
buffers are append-only ``bytearray`` instances; ``drain_log`` returns the
slice past the caller's last seq.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time


class TaskExecutor:
    def __init__(self, wrapped_payload: str, *, env: dict | None = None):
        self._payload = wrapped_payload
        self._env = env
        self._proc: subprocess.Popen | None = None
        self._stdout = bytearray()
        self._stderr = bytearray()
        self._stdout_lock = threading.Lock()
        self._stderr_lock = threading.Lock()
        self._cancelled = False
        self._kill_timer: threading.Timer | None = None
        self._readers: list[threading.Thread] = []

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        if self._proc is not None:
            raise RuntimeError("already started")
        self._proc = subprocess.Popen(  # noqa: S603 -- payload is intentional
            ["bash", "-c", self._payload],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=self._env,
        )
        # With start_new_session=True the child becomes its own PG leader, so
        # PGID == PID. Cache it: once the leader is reaped via proc.wait(),
        # ``os.getpgid()`` raises ProcessLookupError, but ``os.killpg(pgid,...)``
        # still works to reach surviving children of the PG.
        self._pgid = self._proc.pid
        self._readers = [
            threading.Thread(
                target=self._reader,
                args=(self._proc.stdout, self._stdout, self._stdout_lock),
                daemon=True,
            ),
            threading.Thread(
                target=self._reader,
                args=(self._proc.stderr, self._stderr, self._stderr_lock),
                daemon=True,
            ),
        ]
        for t in self._readers:
            t.start()

    def _reader(self, stream, buf: bytearray, lock: threading.Lock) -> None:
        # read raw bytes in small chunks so we get incremental flushes
        try:
            while True:
                chunk = stream.read1(4096) if hasattr(stream, "read1") else stream.read(4096)
                if not chunk:
                    break
                with lock:
                    buf.extend(chunk)
        except Exception:  # pragma: no cover -- closed stream
            pass

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def wait(self, timeout: float | None = None) -> int:
        if self._proc is None:
            raise RuntimeError("not started")
        deadline = None if timeout is None else time.monotonic() + timeout
        try:
            code = self._proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as e:
            raise TimeoutError("wait timed out") from e
        # Wait for readers — but bound by the original timeout. The leader may
        # have died before its (orphaned) children that still own the pipes; in
        # that case the kill-timer's SIGKILL is what closes the pipes.
        for t in self._readers:
            remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
            t.join(timeout=remaining)
        if self._kill_timer is not None:
            self._kill_timer.cancel()
            self._kill_timer = None
        return code

    # ------------------------------------------------------------------
    # Logs
    # ------------------------------------------------------------------

    def drain_log(self, stream: str) -> tuple[bytes, int]:
        """Return (data, new_total_size) for the given stream.

        Each call returns *only* the bytes that have arrived since the
        previous call for the same stream. The caller tracks ``seq``.
        """
        if stream == "stdout":
            buf, lock = self._stdout, self._stdout_lock
            attr = "_stdout_drained"
        elif stream == "stderr":
            buf, lock = self._stderr, self._stderr_lock
            attr = "_stderr_drained"
        else:
            raise ValueError(stream)
        prev = getattr(self, attr, 0)
        with lock:
            data = bytes(buf[prev:])
            new_total = len(buf)
        setattr(self, attr, new_total)
        return data, new_total

    @property
    def stdout(self) -> bytes:
        with self._stdout_lock:
            return bytes(self._stdout)

    @property
    def stderr(self) -> bytes:
        with self._stderr_lock:
            return bytes(self._stderr)

    # ------------------------------------------------------------------
    # Cancellation
    # ------------------------------------------------------------------

    def request_cancel(self, sigterm_grace_sec: float = 10.0) -> None:
        if self._proc is None:
            return
        if self._proc.poll() is not None:
            return
        if self._cancelled:
            # already triggered; just refresh the kill-timer if needed
            return
        self._cancelled = True
        try:
            os.killpg(self._pgid, signal.SIGTERM)
        except ProcessLookupError:  # pragma: no cover -- already exited
            return

        def _kill() -> None:
            try:
                os.killpg(self._pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        self._kill_timer = threading.Timer(sigterm_grace_sec, _kill)
        self._kill_timer.daemon = True
        self._kill_timer.start()

    def __del__(self) -> None:  # pragma: no cover -- best effort cleanup
        try:
            if self._proc is not None and self._proc.poll() is None:
                self.request_cancel(0.1)
                time.sleep(0.2)
        except Exception:
            pass
