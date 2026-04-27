"""Worker main loop.

Drives one (or one-at-a-time) task at a time:

1. Poll server for next task or cancel signal.
2. Wrap payload with ``__RE_PWD__`` marker around stored pwd, run via
   ``TaskExecutor``.
3. Stream stdout/stderr via ``client.log`` every ``log_flush_sec`` or whenever
   ``log_flush_bytes`` accumulates.
4. On cancel signal, request cancel with grace, then SIGKILL.
5. On exit:
   - parse the pwd marker, strip from stdout
   - collect artifacts per task ``collect`` globs
   - upload artifacts via ``upload_blob``
   - report final state via ``finish``
6. Persist pwd to ``state.json``.

The runner is single-threaded over tasks (per design "串行执行").
"""

from __future__ import annotations

import base64
import logging
import time

from ..shared import task_signing
from ..shared.models import (
    Artifact,
    SignedTask,
    Task,
    TaskKind,
    WorkerStatus,
)
from . import collector, pwd_state
from .client import WorkerClient
from .config import WorkerConfig
from .executor import TaskExecutor

log = logging.getLogger(__name__)


class WorkerRunner:
    def __init__(self, config: WorkerConfig, client: WorkerClient):
        self.config = config
        self.client = client
        self._stop = False
        self._server_pubkey_blob: bytes | None = None

    # ------------------------------------------------------------------
    # State persistence
    # ------------------------------------------------------------------

    def load_state(self) -> dict:
        return pwd_state.load_state(self.config.state_file)

    def save_state(self, state: dict) -> None:
        pwd_state.save_state(self.config.state_file, state)

    # ------------------------------------------------------------------
    # Main entry
    # ------------------------------------------------------------------

    def stop(self) -> None:
        self._stop = True

    def run_forever(self) -> None:  # pragma: no cover -- driven by external loop in tests
        while not self._stop:
            try:
                self.tick()
            except Exception as e:  # noqa: BLE001
                log.warning("worker tick failed: %s", e)
            time.sleep(self.config.poll_interval_sec)

    def tick(self) -> None:
        """One iteration: poll, possibly run a task to completion."""
        resp = self.client.poll(WorkerStatus.IDLE, current_task_id=None)
        if resp.task is None:
            return
        signed: SignedTask = resp.task
        try:
            self._verify_signed_task(signed)
            self._enforce_seq(signed.task)
        except task_signing.TaskSignatureError as e:
            log.error("rejecting task %s: %s", signed.task.task_id, e)
            # Best-effort: try to mark the task FAILED on the server. A hostile
            # task may not even exist server-side (e.g. someone injected a
            # forged poll response) so finish may 404 — that's fine.
            try:
                self.client.finish(
                    signed.task.task_id,
                    exit_code=None,
                    final_pwd=None,
                    artifacts=[],
                    error=f"bad_task_signature: {e}",
                )
            except Exception as send_exc:  # noqa: BLE001
                log.warning(
                    "could not report bad-signature finish for %s: %s",
                    signed.task.task_id,
                    send_exc,
                )
            return
        self.execute_task(signed.task)

    # ------------------------------------------------------------------
    # Signature verification
    # ------------------------------------------------------------------

    def _server_pubkey(self) -> bytes:
        """Lazy-load the server's task-signing public key from state.json."""
        if self._server_pubkey_blob is not None:
            return self._server_pubkey_blob
        state = self.load_state()
        b64 = state.get("server_pubkey_b64")
        if not b64:
            raise task_signing.TaskSignatureError(
                "no server pubkey on file; re-run 'worker init' to fetch it"
            )
        self._server_pubkey_blob = base64.b64decode(b64)
        return self._server_pubkey_blob

    def _verify_signed_task(self, signed: SignedTask) -> None:
        pub = self._server_pubkey()
        # bind the task to *this* worker; refuse work signed for someone else
        if signed.task.worker_name != self.config.name:
            raise task_signing.TaskSignatureError(
                f"task addressed to {signed.task.worker_name!r}, not {self.config.name!r}"
            )
        task_signing.verify_task(
            signed.task,
            signature_b64=signed.signature_b64,
            server_pubkey_blob=pub,
        )

    def _enforce_seq(self, task: Task) -> None:
        """Strict-monotonic guard on the per-worker command id.

        The server promises ``worker_seq`` strictly increases for each worker
        as tasks are queued. The worker mirrors that promise: any seq <= the
        last one it executed is dropped (replay / out-of-order delivery).
        """
        state = self.load_state()
        last = int(state.get("last_task_seq", 0))
        seq = int(task.worker_seq)
        if seq <= last:
            raise task_signing.TaskSignatureError(
                f"out-of-order worker_seq: got {seq}, last_seen {last}"
            )

    def _commit_seq(self, task: Task) -> None:
        state = self.load_state()
        state["last_task_seq"] = int(task.worker_seq)
        self.save_state(state)

    # ------------------------------------------------------------------
    # Single-task execution
    # ------------------------------------------------------------------

    def execute_task(self, task: Task) -> None:
        # Once we agree to execute this task, advance our seq cursor so a
        # later replay of the same task_id (with the same seq) is rejected.
        self._commit_seq(task)
        state = self.load_state()
        pwd = state.get("pwd") or str(self.config.workdir)

        if task.kind == TaskKind.fetch:
            # No payload, just collect from a given path
            self._run_fetch(task, pwd)
            return

        wrapped = pwd_state.wrap_payload_command(task.payload, pwd)
        ex = TaskExecutor(wrapped)
        ex.start()

        last_flush = time.monotonic()
        stdout_seq = 0
        stderr_seq = 0
        timeout_at: float | None = None
        if task.limits.timeout_sec is not None:
            timeout_at = time.monotonic() + task.limits.timeout_sec

        cancel_requested = False
        timed_out = False

        while ex.is_running():
            stdout_seq, stderr_seq, last_flush = self._maybe_flush(
                ex, task.task_id, stdout_seq, stderr_seq, last_flush, force=False
            )

            # cancel signal via poll
            poll_resp = self.client.poll(WorkerStatus.BUSY, current_task_id=task.task_id)
            if poll_resp.cancel_task_id == task.task_id and not cancel_requested:
                ex.request_cancel(sigterm_grace_sec=self.config.sigterm_grace_sec)
                cancel_requested = True

            if (
                timeout_at is not None
                and time.monotonic() >= timeout_at
                and not timed_out
            ):
                ex.request_cancel(sigterm_grace_sec=self.config.sigterm_grace_sec)
                cancel_requested = True
                timed_out = True

            time.sleep(self.config.poll_interval_sec)

        try:
            exit_code = ex.wait(timeout=max(2.0, self.config.sigterm_grace_sec + 5))
        except TimeoutError:
            exit_code = None

        # Final flush of logs (after stripping the pwd marker).
        new_pwd, stripped_stdout = pwd_state.extract_pwd_marker(ex.stdout)
        # send the residual bytes that the user should see
        residual_stdout = stripped_stdout[stdout_seq:]
        if residual_stdout:
            self.client.log(task.task_id, stdout_seq, _stream("stdout"), residual_stdout)
            stdout_seq += len(residual_stdout)
        residual_stderr = ex.stderr[stderr_seq:]
        if residual_stderr:
            self.client.log(task.task_id, stderr_seq, _stream("stderr"), residual_stderr)
            stderr_seq += len(residual_stderr)

        if new_pwd:
            state["pwd"] = new_pwd
            self.save_state(state)

        # Collect artifacts (only on natural exit; not collected on quota error)
        error: str | None = None
        artifacts: list[Artifact] = []
        if not cancel_requested and not timed_out:
            try:
                items = collector.collect(
                    root=self.config.workdir,
                    patterns=task.collect,
                    limits=task.limits,
                )
                for it in items:
                    self.client.upload_blob(task.task_id, it.rel_path, it.abs_path.read_bytes(), it.sha256)
                    artifacts.append(Artifact(path=it.rel_path, size=it.size, sha256=it.sha256))
            except collector.QuotaExceeded as e:
                error = f"collect quota exceeded: {e}"
                artifacts = []
        elif timed_out:
            error = "timeout"
        else:
            error = "cancelled"

        self.client.finish(
            task.task_id,
            exit_code=exit_code,
            final_pwd=new_pwd,
            artifacts=artifacts,
            error=error,
        )

    def _run_fetch(self, task: Task, pwd: str) -> None:
        """Handle a kind=fetch task: just collect under task.fetch_path."""
        from pathlib import Path

        root = Path(task.fetch_path) if task.fetch_path else Path(pwd)
        artifacts: list[Artifact] = []
        error: str | None = None
        try:
            items = collector.collect(root=root, patterns=task.collect, limits=task.limits)
            for it in items:
                self.client.upload_blob(task.task_id, it.rel_path, it.abs_path.read_bytes(), it.sha256)
                artifacts.append(Artifact(path=it.rel_path, size=it.size, sha256=it.sha256))
        except collector.QuotaExceeded as e:
            error = f"collect quota exceeded: {e}"
            artifacts = []
        except Exception as e:  # noqa: BLE001
            error = f"fetch_failed: {e}"

        self.client.finish(
            task.task_id,
            exit_code=0 if error is None else 1,
            final_pwd=None,
            artifacts=artifacts,
            error=error,
        )

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _maybe_flush(
        self,
        ex: TaskExecutor,
        task_id: str,
        stdout_seq: int,
        stderr_seq: int,
        last_flush: float,
        *,
        force: bool,
    ) -> tuple[int, int, float]:
        now = time.monotonic()
        due = force or (now - last_flush >= self.config.log_flush_sec)
        # also flush by size
        for stream_name, seq, snapshot in (
            ("stdout", stdout_seq, ex.stdout),
            ("stderr", stderr_seq, ex.stderr),
        ):
            if not due and len(snapshot) - seq < self.config.log_flush_bytes:
                continue
            data = snapshot[seq:]
            if not data:
                continue
            self.client.log(task_id, seq, _stream(stream_name), data)
            if stream_name == "stdout":
                stdout_seq += len(data)
            else:
                stderr_seq += len(data)
        if due:
            last_flush = now
        return stdout_seq, stderr_seq, last_flush


def _stream(name: str):
    from ..shared.models import LogStream

    return LogStream(name)
