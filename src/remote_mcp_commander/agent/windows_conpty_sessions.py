"""Policy-bound local facade for existing PTY response models."""
from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from datetime import UTC, datetime

from remote_mcp_commander.agent.input_receipt import input_receipt
from remote_mcp_commander.agent.output_lines import wait_for_output_progress
from remote_mcp_commander.agent.session_diagnostics import session_diagnostics
from remote_mcp_commander.agent.windows_conpty_async import (
    LocalAsyncConPty,
    LocalConPtySessionManager,
)
from remote_mcp_commander.agent.windows_conpty_output import (
    conpty_output,
    conpty_output_lines,
    protocol_state,
)
from remote_mcp_commander.agent.windows_conpty_policy import resolve_conpty_profile
from remote_mcp_commander.config import Settings
from remote_mcp_commander.protocol import (
    SESSION_ID_PATTERN,
    CommandErrorCode,
    ProcessSignal,
    PtySessionDiscardResult,
    PtySessionInputResult,
    PtySessionLineOutput,
    PtySessionLineOutputRequest,
    PtySessionOutput,
    PtySessionOutputRequest,
    PtySessionResizeResult,
    PtySessionSnapshot,
    RuntimeSessionInfo,
    SessionSignalResult,
)


@dataclass(frozen=True)
class _Session:
    profile: str
    accepts_input: bool
    started_at: datetime
    native: LocalAsyncConPty


class WindowsPtySessionManager:
    """Only trusted callers may assert consumed start approval; not a public endpoint."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.native = LocalConPtySessionManager(
            max_active=settings.pty_max_active,
            history_limit=max(
                settings.pty_max_active, min(settings.session_history_limit, 128),
            ),
        )
        self._sessions: dict[str, _Session] = {}
        self._lock = asyncio.Lock()
        self._closed = False

    @staticmethod
    def _reject(
        request_id: str, session_id: str, error: str,
        *, error_code: CommandErrorCode | None = None,
    ) -> PtySessionSnapshot:
        return PtySessionSnapshot(
            request_id=request_id, session_id=session_id, state="failed",
            rejected=True, error=error, error_code=error_code,
        )

    @staticmethod
    def _diagnostics(session, view) -> dict:
        phase, input_state = session_diagnostics(
            protocol_state(view), input_enabled=session.accepts_input,
            starting=view.state == "starting", finishing=view.state == "closing",
        )
        return {"lifecycle_phase": phase, "input_state": input_state}

    async def status(self, request_id: str, session_id: str) -> PtySessionSnapshot:
        session = self._sessions.get(session_id)
        if session is None:
            return self._reject(request_id, session_id, "PTY session not found")
        view = session.native.snapshot()
        state = protocol_state(view)
        return PtySessionSnapshot(
            request_id=request_id, session_id=session_id, executable=session.profile,
            pid=view.pid, state=state, columns=view.columns, rows=view.rows,
            **self._diagnostics(session, view),
            started_at=session.started_at, returncode=view.returncode, output=view.text,
            output_truncated=view.truncated, error=view.error,
            error_code="execution_timeout" if state == "timed_out" else None,
        )

    async def start(
        self, request_id: str, session_id: str, argv: list[str], *,
        approved_start: bool = False, cwd: str | None = None,
        env_overrides: dict[str, str] | None = None, columns: int = 80, rows: int = 24,
    ) -> PtySessionSnapshot:
        if not re.fullmatch(SESSION_ID_PATTERN, session_id):
            raise ValueError("invalid PTY session ID")
        if not approved_start:
            return self._reject(
                request_id, session_id, "Windows terminal approval required",
                error_code="policy_rejected",
            )
        if not 20 <= columns <= 500 or not 5 <= rows <= 200:
            return self._reject(
                request_id, session_id, "invalid PTY dimensions",
                error_code="invalid_execution_context",
            )
        try:
            plan = resolve_conpty_profile(
                argv, enabled=self.settings.windows_conpty_enabled,
                personal_mode=self.settings.personal_mode,
                allowlist=self.settings.explicit_pty_executable_allowlist,
                cwd=cwd, env=env_overrides,
            )
            async with self._lock:
                if self._closed or session_id in self._sessions:
                    raise RuntimeError("PTY registry closed or session ID already exists")
                worker = self.native.start(
                    session_id, plan.executable, list(plan.args), columns=columns, rows=rows,
                    timeout_s=self.settings.pty_timeout_s,
                    max_output_bytes=min(self.settings.max_output_bytes, 262144),
                    max_input_bytes=min(self.settings.pty_input_max_bytes, 16384),
                )
                self._sessions[session_id] = _Session(
                    plan.profile, plan.accepts_input, datetime.now(UTC), worker,
                )
                for key in list(self._sessions):
                    try:
                        self.native.get(key)
                    except KeyError:
                        del self._sessions[key]
            try:
                await worker.wait_ready(timeout_s=10)
            except (TimeoutError, asyncio.CancelledError):
                worker.request_stop()
                raise
            view = await self.status(request_id, session_id)
            if view.state == "failed":
                return view.model_copy(update={"rejected": True})
            return view
        except (OSError, ValueError, RuntimeError) as exc:
            return self._reject(request_id, session_id, str(exc))

    async def output(
        self, request_id: str, session_id: str, *, offset: int, max_chars: int, wait_ms: int = 0,
    ) -> PtySessionOutput:
        session = self._sessions.get(session_id)
        if session is None:
            return PtySessionOutput(
                request_id=request_id, session_id=session_id, state="failed",
                rejected=True, error="PTY session not found",
            )
        request = PtySessionOutputRequest(
            request_id=request_id, session_id=session_id, offset=offset, max_chars=max_chars,
        )
        def ready():
            view = session.native.snapshot()
            return (offset != len(view.text) or view.truncated
                    or protocol_state(view) != "running")

        waited, timed_out = await wait_for_output_progress(ready, wait_ms=wait_ms)
        return conpty_output(request, session.native.snapshot()).model_copy(
            update={"waited_ms": waited, "wait_timed_out": timed_out},
        )

    async def output_lines(
        self, request_id: str, session_id: str, *, offset: int, max_lines: int,
        wait_ms: int = 0,
    ) -> PtySessionLineOutput:
        session = self._sessions.get(session_id)
        if session is None:
            return PtySessionLineOutput(
                request_id=request_id, session_id=session_id, state="failed",
                rejected=True, error="PTY session not found",
            )
        request = PtySessionLineOutputRequest(
            request_id=request_id, session_id=session_id, offset=offset,
            max_lines=max_lines, wait_ms=wait_ms,
        )
        return await conpty_output_lines(request, session.native.snapshot)

    async def input(self, request_id: str, session_id: str, data: str) -> PtySessionInputResult:
        encoded = data.encode("utf-8")
        requested = len(encoded)
        fields = dict(request_id=request_id, session_id=session_id)
        session = self._sessions.get(session_id)
        if session is None or not session.accepts_input:
            return PtySessionInputResult(
                **fields, **input_receipt(requested), rejected=True, error="PTY input not allowed",
            )
        if not encoded or len(encoded) > min(self.settings.pty_input_max_bytes, 16384):
            return PtySessionInputResult(
                **fields, **input_receipt(requested), rejected=True,
                error="PTY input exceeds byte bounds",
            )
        try:
            result = await session.native.write_input(encoded)
            rejected = result.closed or result.timed_out
            return PtySessionInputResult(
                **fields,
                **input_receipt(requested, result.accepted_bytes, timed_out=result.timed_out),
                rejected=rejected,
                error="PTY input closed or timed out" if rejected else None,
            )
        except (OSError, ValueError, RuntimeError) as exc:
            return PtySessionInputResult(
                **fields, **input_receipt(requested, timed_out=isinstance(exc, TimeoutError),
                                         uncertain=True),
                rejected=True, error=f"{type(exc).__name__}; delivery uncertain",
            )

    async def resize(
        self, request_id: str, session_id: str, *, columns: int, rows: int,
    ) -> PtySessionResizeResult:
        fields = dict(request_id=request_id, session_id=session_id)
        session = self._sessions.get(session_id)
        if session is None:
            return PtySessionResizeResult(**fields, rejected=True, error="PTY session not found")
        try:
            if not 20 <= columns <= 500 or not 5 <= rows <= 200:
                raise ValueError("invalid PTY dimensions")
            await session.native.resize(columns, rows)
            return PtySessionResizeResult(**fields, columns=columns, rows=rows)
        except (OSError, ValueError, RuntimeError) as exc:
            view = session.native.snapshot()
            return PtySessionResizeResult(
                **fields, columns=view.columns, rows=view.rows, rejected=True,
                error=type(exc).__name__,
            )

    async def cancel(self, request_id: str, session_id: str) -> PtySessionSnapshot:
        session = self._sessions.get(session_id)
        if session is None:
            return self._reject(request_id, session_id, "PTY session not found")
        try:
            await session.native.cancel()
        except TimeoutError:
            view = await self.status(request_id, session_id)
            return view.model_copy(update={
                "rejected": True, "error": "PTY cleanup still active",
            })
        return await self.status(request_id, session_id)

    async def discard(self, request_id: str, session_id: str) -> PtySessionDiscardResult:
        fields = dict(request_id=request_id, session_id=session_id)
        async with self._lock:
            session = self._sessions.get(session_id)
            if session is None or session.native.active:
                return PtySessionDiscardResult(
                    **fields, rejected=True, error="PTY session missing or still active",
                )
            self.native.discard(session_id)
            del self._sessions[session_id]
        return PtySessionDiscardResult(**fields, discarded=True)

    def list_sessions(self, *, include_completed: bool = False) -> list[RuntimeSessionInfo]:
        result = []
        for identifier, session in self._sessions.items():
            view = session.native.snapshot()
            state = protocol_state(view)
            if not include_completed and state != "running":
                continue
            result.append(RuntimeSessionInfo(
                session_id=identifier, kind="pty", executable=session.profile, pid=view.pid,
                state=state, started_at=session.started_at, returncode=view.returncode,
                **self._diagnostics(session, view),
                timeout_s=self.settings.pty_timeout_s, output_chars=len(view.text),
                output_truncated=view.truncated,
            ))
        return result

    async def list_infos(self, *, include_completed: bool) -> list[RuntimeSessionInfo]:
        return self.list_sessions(include_completed=include_completed)

    async def signal_session(
        self, request_id: str, session_id: str, requested_signal: ProcessSignal,
    ) -> SessionSignalResult:
        return SessionSignalResult(
            request_id=request_id, session_id=session_id, kind="pty",
            signal=requested_signal, rejected=True,
            error="Windows PTY signals are unavailable; use session cancel",
        )

    async def cancel_all(self) -> None:
        async with self._lock:
            self._closed = True
        try:
            await self.native.close_all()
        except TimeoutError as exc:
            # Never reconnect with an old native owner still active.
            raise RuntimeError("Windows PTY cleanup incomplete; Agent must stop") from exc
