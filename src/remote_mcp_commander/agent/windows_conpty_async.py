"""Local asynchronous ConPTY ownership; no remote dispatch."""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass, field, replace
from pathlib import Path
from queue import Empty, Queue
from threading import Event, Lock, Thread
from typing import Literal

from remote_mcp_commander.agent.windows_conpty import LocalConPty, open_local_conpty
from remote_mcp_commander.agent.windows_conpty_text import RetainedUtf8Output
from remote_mcp_commander.agent.windows_job_input import NativeInputResult

_POLL = 0.02
State = Literal["starting", "running", "closing", "completed", "cancelled", "timed_out", "failed"]
_TERMINAL = {"completed", "cancelled", "timed_out", "failed"}


@dataclass(frozen=True)
class ConPtySnapshot:
    state: State = "starting"
    pid: int | None = None
    columns: int = 80
    rows: int = 24
    output: bytes = b""
    truncated: bool = False
    returncode: int | None = None
    error: str | None = None
    text: str = ""


@dataclass
class _Request:
    operation: Literal["input", "resize", "close_input"]
    data: bytes = b""
    timeout_s: float = 2
    columns: int = 80
    rows: int = 24
    future: Future = field(default_factory=Future)


class LocalAsyncConPty:
    """A native owner thread retains responsibility even if the caller times out."""

    def __init__(
        self, executable: Path, args: list[str], *, columns: int = 80, rows: int = 24,
        timeout_s: float = 60, max_output_bytes: int = 65536, max_input_bytes: int = 4096,
    ) -> None:
        if not 0 < timeout_s <= 3600:
            raise ValueError("invalid session timeout")
        if not 1 <= columns <= 500 or not 1 <= rows <= 500:
            raise ValueError("invalid ConPTY dimensions")
        if not 1 <= max_output_bytes <= 262144 or not 1 <= max_input_bytes <= 16384:
            raise ValueError("invalid buffer bounds")
        self._executable = executable
        self._args = list(args)
        self._timeout_s = timeout_s
        self._max_output_bytes = max_output_bytes
        self._max_input_bytes = max_input_bytes
        self._snapshot = ConPtySnapshot(columns=columns, rows=rows)
        self._decoder = RetainedUtf8Output(max_output_bytes)
        self._lock = Lock()
        self._stop = Event()
        self._mailbox: Queue[_Request] = Queue(maxsize=1)
        self._busy = False
        self._thread = Thread(target=self._owner, name="conpty-owner", daemon=True)
        self._thread.start()

    def snapshot(self) -> ConPtySnapshot:
        with self._lock:
            return self._snapshot

    @property
    def active(self) -> bool:
        return self._thread.is_alive()

    def _update(self, **changes) -> None:
        with self._lock:
            self._snapshot = replace(self._snapshot, **changes)

    def _publish_output(self, data: bytes, truncated: bool, *, final: bool = False) -> None:
        text = self._decoder.update(data, final=final)
        self._update(output=data, text=text, truncated=truncated)

    def request_stop(self) -> None:
        self._stop.set()

    async def _wait_for(self, predicate: Callable[[], bool], timeout_s: float) -> ConPtySnapshot:
        if not 0 < timeout_s <= 60:
            raise ValueError("invalid wait timeout")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_s
        while not predicate():
            if loop.time() >= deadline:
                raise TimeoutError("ConPTY lifecycle still active")
            await asyncio.sleep(_POLL)
        return self.snapshot()

    async def wait_ready(self, *, timeout_s: float = 10) -> ConPtySnapshot:
        return await self._wait_for(lambda: self.snapshot().state != "starting", timeout_s)

    async def wait(self, *, timeout_s: float = 10) -> ConPtySnapshot:
        return await self._wait_for(lambda: not self.active, timeout_s)

    async def cancel(self, *, timeout_s: float = 10) -> ConPtySnapshot:
        self.request_stop()
        return await self.wait(timeout_s=timeout_s)

    async def _submit(self, request: _Request):
        with self._lock:
            if self._snapshot.state != "running" or self._stop.is_set():
                raise RuntimeError("ConPTY session is not running")
            if self._busy:
                raise RuntimeError("another ConPTY operation is active")
            self._mailbox.put_nowait(request)
            self._busy = True
        loop = asyncio.get_running_loop()
        deadline = loop.time() + request.timeout_s + 2
        try:
            while not request.future.done():
                if loop.time() >= deadline:
                    raise TimeoutError("ConPTY operation outcome uncertain")
                await asyncio.sleep(_POLL)
            return request.future.result()
        except (asyncio.CancelledError, TimeoutError):
            self.request_stop()
            raise
        finally:
            with self._lock:
                self._busy = False

    async def write_input(self, data: bytes, *, timeout_s: float = 2) -> NativeInputResult:
        if not isinstance(data, bytes) or len(data) > self._max_input_bytes:
            raise ValueError("invalid ConPTY input")
        if not 0 < timeout_s <= 10:
            raise ValueError("invalid input timeout")
        return await self._submit(_Request("input", data=data, timeout_s=timeout_s))

    async def resize(self, columns: int, rows: int) -> None:
        if not 1 <= columns <= 500 or not 1 <= rows <= 500:
            raise ValueError("invalid ConPTY dimensions")
        await self._submit(_Request("resize", columns=columns, rows=rows))

    async def close_input(self) -> None:
        await self._submit(_Request("close_input"))

    async def _operate(self, console: LocalConPty, request: _Request):
        if request.operation == "input":
            result = await console.write_input(request.data, timeout_s=request.timeout_s)
            if result.timed_out:
                self.request_stop()
            return result
        if request.operation == "resize":
            console.resize(request.columns, request.rows)
            self._update(columns=request.columns, rows=request.rows)
        else:
            console.close_input()
        return None

    async def _drive(self, console: LocalConPty) -> tuple[State, int | None]:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._timeout_s
        pending: _Request | None = None
        task: asyncio.Task | None = None
        try:
            while True:
                data, truncated = console.output()
                self._publish_output(data, truncated)
                code = console.wait(0)
                if task is not None and task.done():
                    assert pending is not None
                    try:
                        pending.future.set_result(task.result())
                    except Exception as exc:
                        pending.future.set_exception(exc)
                        raise
                    pending = None
                    task = None
                if self._stop.is_set():
                    return "cancelled", code
                if code is not None:
                    return "completed", code
                if loop.time() >= deadline:
                    return "timed_out", None
                if task is None:
                    try:
                        pending = self._mailbox.get_nowait()
                    except Empty:
                        pass
                    else:
                        task = asyncio.create_task(self._operate(console, pending))
                await asyncio.sleep(_POLL)
        finally:
            self._update(state="closing")
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            if pending is not None and not pending.future.done():
                pending.future.set_exception(RuntimeError("ConPTY session is closing"))
            self._reject_queued()

    def _reject_queued(self) -> None:
        with self._lock:
            while True:
                try:
                    request = self._mailbox.get_nowait()
                except Empty:
                    break
                request.future.set_exception(RuntimeError("ConPTY session is closed"))

    async def _run(self) -> None:
        try:
            if self._stop.is_set():
                self._update(state="cancelled")
                return
            initial = self.snapshot()
            with open_local_conpty(
                self._executable, self._args, columns=initial.columns, rows=initial.rows,
                max_output_bytes=self._max_output_bytes, max_input_bytes=self._max_input_bytes,
            ) as console:
                self._update(state="running", pid=console.pid)
                state, code = await self._drive(console)
            data, truncated = console.output()
            self._publish_output(data, truncated, final=True)
            self._update(state=state, returncode=code)
        except Exception as exc:
            current = self.snapshot()
            self._publish_output(current.output, current.truncated, final=True)
            self._update(state="failed", error=type(exc).__name__)
        finally:
            if self.snapshot().state not in _TERMINAL:
                self._update(state="failed", error="owner stopped")
            self._reject_queued()

    def _owner(self) -> None:
        asyncio.run(self._run())


class LocalConPtySessionManager:
    """Bounded registry; a closing or stalled native thread retains its active slot."""

    def __init__(self, *, max_active: int = 1, history_limit: int = 32) -> None:
        if not 1 <= max_active <= 8 or not max_active <= history_limit <= 128:
            raise ValueError("invalid registry limits")
        self.max_active = max_active
        self.history_limit = history_limit
        self._sessions: dict[str, LocalAsyncConPty] = {}
        self._lock = Lock()
        self._closed = False

    def start(
        self, session_id: str, executable: Path, args: list[str], **kwargs,
    ) -> LocalAsyncConPty:
        if not session_id or len(session_id) > 128:
            raise ValueError("invalid session ID")
        with self._lock:
            if self._closed:
                raise RuntimeError("ConPTY registry is closed")
            if session_id in self._sessions:
                raise ValueError("ConPTY session already exists")
            if sum(session.active for session in self._sessions.values()) >= self.max_active:
                raise RuntimeError("too many active ConPTY sessions")
            if len(self._sessions) >= self.history_limit:
                for key, session in list(self._sessions.items()):
                    if not session.active:
                        del self._sessions[key]
                        break
            if len(self._sessions) >= self.history_limit:
                raise RuntimeError("ConPTY history is full")
            session = LocalAsyncConPty(executable, args, **kwargs)
            self._sessions[session_id] = session
            return session

    def get(self, session_id: str) -> LocalAsyncConPty:
        with self._lock:
            return self._sessions[session_id]

    def discard(self, session_id: str) -> None:
        with self._lock:
            if self._sessions[session_id].active:
                raise RuntimeError("cannot discard an active ConPTY session")
            del self._sessions[session_id]

    async def close_all(self, *, timeout_s: float = 10) -> None:
        with self._lock:
            self._closed = True
            sessions = list(self._sessions.values())
            for session in sessions:
                session.request_stop()
        await asyncio.gather(*(session.wait(timeout_s=timeout_s) for session in sessions))
