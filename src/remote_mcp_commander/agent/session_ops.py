from __future__ import annotations

import asyncio
import codecs
import os
import signal
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from remote_mcp_commander.agent.env_policy import merge_command_env
from remote_mcp_commander.agent.file_ops import resolve_allowed_directory
from remote_mcp_commander.agent.input_receipt import input_receipt
from remote_mcp_commander.agent.native_commands import (
    WINDOWS_STDIN_PROFILE,
    is_windows,
    native_launch_args,
    validate_native_options,
    windows_launch_context,
)
from remote_mcp_commander.agent.output_lines import wait_for_line_page, wait_for_output_progress
from remote_mcp_commander.agent.session_diagnostics import session_diagnostics
from remote_mcp_commander.agent.system_ops import process_create_time_ms, process_signal_value
from remote_mcp_commander.agent.windows_devtools import VERSION_PROFILES
from remote_mcp_commander.agent.windows_job_async import NativeJobSession, _Capture
from remote_mcp_commander.policy import (
    TRUSTED_GENERIC_EXEC_PATH,
    resolve_generic_executable,
    validate_generic_argv,
)
from remote_mcp_commander.protocol import (
    CommandErrorCode,
    CommandErrorDetailCode,
    CommandSessionDiscardResult,
    CommandSessionInputResult,
    CommandSessionLineOutput,
    CommandSessionOutput,
    CommandSessionSnapshot,
    CommandSessionState,
    CommandSessionStdinCloseResult,
    ProcessSignal,
    RuntimeSessionInfo,
    SessionSignalResult,
)


@dataclass
class _CommandSession:
    session_id: str
    executable: str
    process: asyncio.subprocess.Process | NativeJobSession
    started_at: datetime
    create_time_ms: int | None = None
    cwd: str | None = None
    timeout_s: float = 300.0
    state: CommandSessionState = "running"
    finished_at: datetime | None = None
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    error: str | None = None
    cancel_requested: bool = False
    stdin_closed: bool = False
    task: asyncio.Task[None] | None = None
    stdout_event: asyncio.Event = field(default_factory=asyncio.Event)
    stderr_event: asyncio.Event = field(default_factory=asyncio.Event)


class CommandSessionManager:
    def __init__(
        self,
        *,
        allowlist: set[str],
        timeout_s: float,
        max_output_bytes: int,
        max_active: int = 4,
        history_limit: int = 100,
        max_input_bytes: int = 16_384,
        exec_search_path: str = TRUSTED_GENERIC_EXEC_PATH,
        policy_mode: str = "hardened",
        child_env: dict[str, str] | None = None,
        roots: list[Path] | None = None,
        windows_tool_registry_json: str = "{}",
    ) -> None:
        self.allowlist = allowlist
        self.timeout_s = timeout_s
        self.max_output_bytes = max_output_bytes
        self.max_active = max_active
        self.history_limit = history_limit
        self.max_input_bytes = max_input_bytes
        self.exec_search_path = exec_search_path
        self.policy_mode = policy_mode
        self.child_env = child_env or {"PATH": exec_search_path}
        self.roots = roots or []
        self.windows_tool_registry_json = windows_tool_registry_json
        self._sessions: dict[str, _CommandSession] = {}
        self._lock = asyncio.Lock()

    @staticmethod
    def _diagnostics(session: _CommandSession) -> dict:
        native = isinstance(session.process, NativeJobSession)
        writer = session.process.stdin
        phase, input_state = session_diagnostics(
            session.state,
            input_enabled=(
                session.executable == WINDOWS_STDIN_PROFILE if native else writer is not None
            ),
            input_closed=session.stdin_closed or (writer is not None and writer.is_closing()),
            finishing=session.cancel_requested or session.process.returncode is not None,
        )
        return {"lifecycle_phase": phase, "input_state": input_state}

    def _snapshot(self, request_id: str, session: _CommandSession) -> CommandSessionSnapshot:
        return CommandSessionSnapshot(
            request_id=request_id,
            session_id=session.session_id,
            executable=session.executable,
            pid=session.process.pid,
            create_time_ms=session.create_time_ms,
            state=session.state,
            **self._diagnostics(session),
            cwd=session.cwd,
            timeout_s=session.timeout_s,
            started_at=session.started_at,
            finished_at=session.finished_at,
            returncode=session.returncode,
            stdout=session.stdout,
            stderr=session.stderr,
            stdout_truncated=session.stdout_truncated,
            stderr_truncated=session.stderr_truncated,
            error=session.error,
            error_code="execution_timeout" if session.state == "timed_out" else None,
        )

    def _error_snapshot(
        self, request_id: str, session_id: str, error: str,
        *, error_code: CommandErrorCode | None = None,
        error_detail_code: CommandErrorDetailCode | None = None,
    ) -> CommandSessionSnapshot:
        return CommandSessionSnapshot(
            request_id=request_id,
            session_id=session_id,
            state="failed",
            rejected=True,
            error=error,
            error_code=error_code,
            error_detail_code=error_detail_code,
        )

    def _prune_completed(self) -> None:
        if len(self._sessions) < self.history_limit:
            return
        removable = [
            session_id
            for session_id, session in self._sessions.items()
            if session.state != "running"
        ]
        while len(self._sessions) >= self.history_limit and removable:
            self._sessions.pop(removable.pop(0), None)

    async def start(
        self,
        request_id: str,
        session_id: str,
        argv: list[str],
        *,
        cwd: str | None = None,
        env_overrides: dict[str, str] | None = None,
        timeout_s: float | None = None,
    ) -> CommandSessionSnapshot:
        policy_error = validate_generic_argv(
            argv, mode=self.policy_mode, personal_allowlist=self.allowlist
        )
        if policy_error is not None:
            return self._error_snapshot(
                request_id, session_id, policy_error, error_code="policy_rejected",
            )
        native_error = validate_native_options(argv, cwd=cwd, env=env_overrides)
        if native_error is not None:
            return self._error_snapshot(
                request_id, session_id, native_error,
                error_code="invalid_execution_context",
                error_detail_code="native_options_invalid",
            )
        executable = Path(argv[0]).name
        if executable not in self.allowlist:
            return self._error_snapshot(
                request_id,
                session_id,
                f"executable not allowed: {executable}",
                error_code="profile_not_allowed",
            )
        if executable in VERSION_PROFILES:
            resolved = await asyncio.to_thread(
                resolve_generic_executable, executable, search_path=self.exec_search_path,
                windows_tool_registry_json=self.windows_tool_registry_json,
            )
        else:
            resolved = resolve_generic_executable(executable, search_path=self.exec_search_path)
        if resolved is None:
            return self._error_snapshot(
                request_id,
                session_id,
                f"executable not found in trusted path: {executable}",
                error_code="profile_unresolved",
            )
        if timeout_s is not None and not 1.0 <= timeout_s <= 3600.0:
            return self._error_snapshot(
                request_id, session_id, "session timeout must be between 1 and 3600 seconds",
                error_code="invalid_execution_context",
            )
        effective_timeout = timeout_s or self.timeout_s
        if is_windows():
            try:
                resolved_cwd, process_env = windows_launch_context()
            except (OSError, PermissionError, ValueError) as exc:
                return self._error_snapshot(
                    request_id, session_id, str(exc),
                    error_code="invalid_execution_context",
                )
        else:
            try:
                resolved_cwd = (
                    resolve_allowed_directory(cwd, self.roots) if cwd is not None else None
                )
            except (OSError, PermissionError, ValueError) as exc:
                return self._error_snapshot(
                    request_id, session_id, str(exc),
                    error_code="invalid_execution_context",
                    error_detail_code="working_directory_invalid",
                )
            try:
                process_env = merge_command_env(
                    self.child_env,
                    env_overrides or {},
                    personal_mode=self.policy_mode == "personal",
                )
            except (OSError, PermissionError, ValueError) as exc:
                return self._error_snapshot(
                    request_id, session_id, str(exc),
                    error_code="invalid_execution_context",
                    error_detail_code="environment_invalid",
                )

        async with self._lock:
            self._prune_completed()
            if len(self._sessions) >= self.history_limit:
                return self._error_snapshot(request_id, session_id, "session history is full")
            active = sum(1 for session in self._sessions.values() if session.state == "running")
            if active >= self.max_active:
                return self._error_snapshot(
                    request_id, session_id, "too many active command sessions",
                    error_detail_code="active_command_limit",
                )
            if session_id in self._sessions:
                return self._error_snapshot(request_id, session_id, "session already exists")
            try:
                if is_windows():
                    if executable == WINDOWS_STDIN_PROFILE:
                        process = NativeJobSession(
                            Path(resolved), native_launch_args(argv), interactive=True,
                        )
                    else:
                        process = NativeJobSession(Path(resolved), native_launch_args(argv))
                else:
                    process = await asyncio.create_subprocess_exec(
                        resolved,
                        *argv[1:],
                        close_fds=True,
                        stdin=asyncio.subprocess.PIPE,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                        env=process_env,
                        cwd=resolved_cwd,
                        start_new_session=(os.name == "posix"),
                    )
            except FileNotFoundError:
                return self._error_snapshot(
                    request_id, session_id, "executable not found",
                    error_code="launch_not_found",
                )
            except Exception as exc:  # defensive OS boundary
                return self._error_snapshot(
                    request_id,
                    session_id,
                    f"session start failed: {type(exc).__name__}",
                    error_code=(
                        "launch_permission_denied" if isinstance(exc, PermissionError)
                        else "launch_failed"
                    ),
                )

            session = _CommandSession(
                session_id=session_id,
                executable=executable,
                process=process,
                started_at=datetime.now(UTC),
                create_time_ms=process_create_time_ms(process.pid),
                cwd=str(resolved_cwd) if resolved_cwd is not None else None,
                timeout_s=effective_timeout,
                stdin_closed=(
                    isinstance(process, NativeJobSession) and executable != WINDOWS_STDIN_PROFILE
                ),
            )
            self._sessions[session_id] = session
            session.task = asyncio.create_task(self._run(session))
            return self._snapshot(request_id, session)

    async def _read_stream(
        self,
        stream: asyncio.StreamReader,
        session: _CommandSession,
        *,
        output_attr: str,
        truncated_attr: str,
    ) -> None:
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        retained_bytes = 0
        while True:
            chunk = await stream.read(4096)
            if not chunk:
                break
            remaining = max(0, self.max_output_bytes - retained_bytes)
            accepted = chunk[:remaining]
            output_event = getattr(session, f"{output_attr}_event")
            if accepted:
                text = decoder.decode(accepted, final=False)
                setattr(session, output_attr, getattr(session, output_attr) + text)
                retained_bytes += len(accepted)
                output_event.set()
            if len(chunk) > remaining:
                setattr(session, truncated_attr, True)
                output_event.set()
        tail = decoder.decode(b"", final=True)
        if tail:
            setattr(session, output_attr, getattr(session, output_attr) + tail)
            getattr(session, f"{output_attr}_event").set()

    async def _wait_readers(
        self, session: _CommandSession, *tasks: asyncio.Task[None],
    ) -> str | None:
        # A descendant can retain a pipe after the direct child has exited.
        # Bound collection; never signal an old process group just to obtain EOF.
        _, pending = await asyncio.wait(tasks, timeout=2.0)
        if pending:
            for task, attr in zip(tasks, ("stdout_truncated", "stderr_truncated"), strict=True):
                if task in pending:
                    setattr(session, attr, True)
                    task.cancel()
            # asyncio.Process has no public close-pipe method. Limit use of the
            # CPython transport to the owned child and its read pipes.
            transport = getattr(session.process, "_transport", None)
            if transport is not None:
                for fd, task in zip((1, 2), tasks, strict=True):
                    if task in pending:
                        pipe = transport.get_pipe_transport(fd)
                        if pipe is not None:
                            pipe.close()
            await asyncio.gather(*tasks, return_exceptions=True)
            return "output drain timed out; descendant cleanup not confirmed"
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                return f"output capture failed: {type(result).__name__}"
        return None

    async def _terminate_process(self, session: _CommandSession) -> None:
        if isinstance(session.process, NativeJobSession):
            session.process.terminate()
            return
        if session.process.returncode is not None:
            return
        try:
            if os.name == "posix":
                os.killpg(session.process.pid, signal.SIGTERM)
            else:
                session.process.terminate()
        except ProcessLookupError:
            return
        try:
            await asyncio.wait_for(session.process.wait(), timeout=2)
        except TimeoutError:
            try:
                if os.name == "posix":
                    os.killpg(session.process.pid, signal.SIGKILL)
                elif session.process.returncode is None:
                    session.process.kill()
            except ProcessLookupError:
                pass
            await session.process.wait()

    async def _run_native(self, session: _CommandSession, process: NativeJobSession) -> None:
        decoders = {
            name: codecs.getincrementaldecoder("utf-8")(errors="replace")
            for name in ("stdout", "stderr")
        }
        offsets = {"stdout": 0, "stderr": 0}

        def progress(stdout: _Capture, stderr: _Capture) -> None:
            for name, capture in (("stdout", stdout), ("stderr", stderr)):
                offset = offsets[name]
                if len(capture.data) > offset:
                    text = decoders[name].decode(bytes(capture.data[offset:]), final=False)
                    offsets[name] = len(capture.data)
                    setattr(session, name, getattr(session, name) + text)
                    getattr(session, f"{name}_event").set()
                if capture.truncated and not getattr(session, f"{name}_truncated"):
                    setattr(session, f"{name}_truncated", True)
                    getattr(session, f"{name}_event").set()

        state: CommandSessionState = "failed"
        error: str | None = None
        try:
            result = await process.capture(
                timeout_s=session.timeout_s,
                max_output_bytes=self.max_output_bytes,
                progress=progress,
            )
            if session.cancel_requested:
                state, error = "cancelled", "session cancelled"
            elif result.timed_out:
                state, error = "timed_out", "session timed out"
            else:
                state = "completed"
        except asyncio.CancelledError:
            state, error = "cancelled", "session cancelled"
        except Exception as exc:
            error = f"native session failed: {type(exc).__name__}"
        finally:
            try:
                process.close()
            except OSError as exc:
                state, error = "failed", f"native session cleanup failed: {type(exc).__name__}"
            for name, decoder in decoders.items():
                setattr(session, name, getattr(session, name) + decoder.decode(b"", final=True))
            session.returncode = process.returncode
            session.stdin_closed = True
            session.state = state
            session.error = error
            session.finished_at = datetime.now(UTC)
            session.stdout_event.set()
            session.stderr_event.set()

    async def _run(self, session: _CommandSession) -> None:
        if isinstance(session.process, NativeJobSession):
            await self._run_native(session, session.process)
            return
        assert session.process.stdout is not None
        assert session.process.stderr is not None
        stdout_task = asyncio.create_task(
            self._read_stream(
                session.process.stdout,
                session,
                output_attr="stdout",
                truncated_attr="stdout_truncated",
            )
        )
        stderr_task = asyncio.create_task(
            self._read_stream(
                session.process.stderr,
                session,
                output_attr="stderr",
                truncated_attr="stderr_truncated",
            )
        )
        terminal_state: CommandSessionState = "failed"
        terminal_error: str | None = None
        try:
            await asyncio.wait_for(session.process.wait(), timeout=session.timeout_s)
            session.returncode = session.process.returncode
            if session.cancel_requested:
                terminal_state = "cancelled"
                terminal_error = "session cancelled"
            else:
                terminal_state = "completed"
        except TimeoutError:
            await self._terminate_process(session)
            session.returncode = session.process.returncode
            terminal_state = "timed_out"
            terminal_error = "session timed out"
        except asyncio.CancelledError:
            await self._terminate_process(session)
            session.returncode = session.process.returncode
            terminal_state = "cancelled"
            terminal_error = "session cancelled"
        except Exception as exc:  # defensive OS boundary
            await self._terminate_process(session)
            session.returncode = session.process.returncode
            terminal_state = "failed"
            terminal_error = f"session failed: {type(exc).__name__}"
        finally:
            capture_error = await self._wait_readers(session, stdout_task, stderr_task)
            if capture_error is not None:
                if terminal_state == "completed":
                    terminal_state = "failed"
                terminal_error = (
                    f"{terminal_error}; {capture_error}" if terminal_error else capture_error
                )
            session.stdin_closed = True
            session.state = terminal_state
            session.error = terminal_error
            session.finished_at = datetime.now(UTC)
            session.stdout_event.set()
            session.stderr_event.set()

    async def write_input(
        self, request_id: str, session_id: str, data: str
    ) -> CommandSessionInputResult:
        encoded = data.encode("utf-8")
        requested = len(encoded)
        session = self._sessions.get(session_id)
        if session is None:
            return CommandSessionInputResult(
                request_id=request_id, session_id=session_id, rejected=True,
                error="session not found", **input_receipt(requested),
            )
        if len(encoded) > self.max_input_bytes:
            return CommandSessionInputResult(
                request_id=request_id, session_id=session_id, rejected=True,
                error="input exceeds size limit", **input_receipt(requested),
            )
        if isinstance(session.process, NativeJobSession):
            if (
                session.executable != WINDOWS_STDIN_PROFILE
                or session.stdin_closed or session.state != "running"
            ):
                return CommandSessionInputResult(
                    request_id=request_id, session_id=session_id, rejected=True,
                    error="session stdin is not writable", **input_receipt(requested),
                )
            if len(encoded) > 16384:
                return CommandSessionInputResult(
                    request_id=request_id, session_id=session_id, rejected=True,
                    error="input exceeds native size limit", **input_receipt(requested),
                )
            try:
                result = await session.process.write_input(encoded, timeout_s=1.0)
            except (OSError, RuntimeError, ValueError) as exc:
                return CommandSessionInputResult(
                    request_id=request_id, session_id=session_id, rejected=True,
                    error=f"native stdin failed: {type(exc).__name__}; outcome uncertain",
                    **input_receipt(
                        requested, timed_out=isinstance(exc, TimeoutError), uncertain=True,
                    ),
                )
            if result.closed:
                session.stdin_closed = True
            error = (
                "native stdin timed out; inspect accepted byte count before further input"
                if result.timed_out
                else "session stdin is closed" if result.closed else None
            )
            return CommandSessionInputResult(
                request_id=request_id, session_id=session_id,
                **input_receipt(requested, result.accepted_bytes, timed_out=result.timed_out),
                rejected=error is not None, error=error,
            )
        writer = session.process.stdin
        if session.state != "running" or writer is None or session.stdin_closed:
            return CommandSessionInputResult(
                request_id=request_id, session_id=session_id, rejected=True,
                error="session stdin is not writable", **input_receipt(requested),
            )
        try:
            writer.write(encoded)
            await asyncio.wait_for(writer.drain(), timeout=1.0)
        except asyncio.CancelledError:
            session.stdin_closed = True
            writer.transport.abort()
            raise
        except TimeoutError:
            session.stdin_closed = True
            writer.transport.abort()
            return CommandSessionInputResult(
                request_id=request_id, session_id=session_id, rejected=True,
                error="stdin drain timed out; delivery uncertain; input channel closed",
                **input_receipt(requested, timed_out=True, uncertain=True),
            )
        except (BrokenPipeError, ConnectionResetError):
            session.stdin_closed = True
            return CommandSessionInputResult(
                request_id=request_id, session_id=session_id, rejected=True,
                error="session stdin is closed; delivery uncertain",
                **input_receipt(requested, uncertain=True),
            )
        return CommandSessionInputResult(
            request_id=request_id, session_id=session_id, **input_receipt(requested, requested)
        )

    async def close_stdin(
        self, request_id: str, session_id: str
    ) -> CommandSessionStdinCloseResult:
        session = self._sessions.get(session_id)
        if session is None:
            return CommandSessionStdinCloseResult(
                request_id=request_id, session_id=session_id, rejected=True,
                error="session not found",
            )
        if session.stdin_closed:
            return CommandSessionStdinCloseResult(
                request_id=request_id, session_id=session_id, closed=True
            )
        if isinstance(session.process, NativeJobSession):
            try:
                session.process.close_input()
            except OSError:
                return CommandSessionStdinCloseResult(
                    request_id=request_id, session_id=session_id, rejected=True,
                    error="native stdin close failed",
                )
            session.stdin_closed = True
            return CommandSessionStdinCloseResult(
                request_id=request_id, session_id=session_id, closed=True,
            )
        writer = session.process.stdin
        if writer is None:
            return CommandSessionStdinCloseResult(
                request_id=request_id, session_id=session_id, rejected=True,
                error="session stdin is unavailable",
            )
        writer.close()
        try:
            await writer.wait_closed()
        except (BrokenPipeError, ConnectionResetError):
            pass
        session.stdin_closed = True
        return CommandSessionStdinCloseResult(
            request_id=request_id, session_id=session_id, closed=True
        )

    async def list_infos(self, *, include_completed: bool) -> list[RuntimeSessionInfo]:
        sessions = list(self._sessions.values())
        if not include_completed:
            sessions = [session for session in sessions if session.state == "running"]
        return [
            RuntimeSessionInfo(
                session_id=session.session_id,
                kind="command",
                executable=session.executable,
                pid=session.process.pid,
                create_time_ms=session.create_time_ms,
                state=session.state,
                **self._diagnostics(session),
                cwd=session.cwd,
                timeout_s=session.timeout_s,
                started_at=session.started_at,
                finished_at=session.finished_at,
                returncode=session.returncode,
                output_chars=len(session.stdout) + len(session.stderr),
                output_truncated=session.stdout_truncated or session.stderr_truncated,
            )
            for session in sessions
        ]

    async def status(self, request_id: str, session_id: str) -> CommandSessionSnapshot:
        session = self._sessions.get(session_id)
        if session is None:
            return self._error_snapshot(request_id, session_id, "session not found")
        return self._snapshot(request_id, session)

    async def output(
        self,
        request_id: str,
        session_id: str,
        *,
        stdout_offset: int,
        stderr_offset: int,
        max_chars: int, wait_ms: int = 0,
    ) -> CommandSessionOutput:
        session = self._sessions.get(session_id)
        if session is None:
            return CommandSessionOutput(
                request_id=request_id,
                session_id=session_id,
                state="failed",
                rejected=True,
                error="session not found",
            )
        if stdout_offset > len(session.stdout) or stderr_offset > len(session.stderr):
            return CommandSessionOutput(
                request_id=request_id,
                session_id=session_id,
                state=session.state,
                next_stdout_offset=len(session.stdout),
                next_stderr_offset=len(session.stderr),
                stdout_truncated=session.stdout_truncated,
                stderr_truncated=session.stderr_truncated,
                rejected=True,
                error="output offset exceeds retained output",
            )
        waited, timed_out = await wait_for_output_progress(
            lambda: (
                session.state != "running"
                or len(session.stdout) > stdout_offset or len(session.stderr) > stderr_offset
                or (session.stdout_truncated and session.stderr_truncated)
            ), wait_ms=wait_ms,
        )
        stdout = session.stdout[stdout_offset : stdout_offset + max_chars]
        stderr = session.stderr[stderr_offset : stderr_offset + max_chars]
        return CommandSessionOutput(
            request_id=request_id,
            session_id=session_id,
            state=session.state,
            stdout=stdout,
            stdout_retained_chars=len(session.stdout), stderr_retained_chars=len(session.stderr),
            stdout_eof=(
                session.state != "running" and stdout_offset + len(stdout) >= len(session.stdout)
            ),
            stderr_eof=(
                session.state != "running" and stderr_offset + len(stderr) >= len(session.stderr)
            ),
            waited_ms=waited, wait_timed_out=timed_out,
            stderr=stderr,
            next_stdout_offset=stdout_offset + len(stdout),
            next_stderr_offset=stderr_offset + len(stderr),
            stdout_truncated=session.stdout_truncated,
            stderr_truncated=session.stderr_truncated,
            error=session.error,
        )

    async def output_lines(
        self,
        request_id: str,
        session_id: str,
        *,
        stream: str,
        offset: int,
        max_lines: int,
        wait_ms: int = 0,
    ) -> CommandSessionLineOutput:
        session = self._sessions.get(session_id)
        if session is None:
            return CommandSessionLineOutput(
                request_id=request_id, session_id=session_id, state="failed",
                stream=stream, rejected=True, error="session not found",
            )
        page, waited_ms, wait_timed_out = await wait_for_line_page(
            lambda: session.stdout if stream == "stdout" else session.stderr,
            lambda: session.state == "running",
            lambda: not (
                session.stdout_truncated if stream == "stdout" else session.stderr_truncated
            ),
            session.stdout_event if stream == "stdout" else session.stderr_event,
            offset=offset,
            max_lines=max_lines,
            wait_ms=wait_ms,
        )
        truncated = session.stdout_truncated if stream == "stdout" else session.stderr_truncated
        return CommandSessionLineOutput(
            request_id=request_id,
            session_id=session_id,
            state=session.state,
            stream=stream,
            content=page.content,
            total_lines=page.total_lines,
            start_line=page.start_line,
            next_line=page.next_line,
            eof=page.eof,
            pending_partial=page.pending_partial,
            output_truncated=truncated,
            waited_ms=waited_ms,
            wait_timed_out=wait_timed_out,
            error=session.error,
        )

    async def signal_session(
        self, request_id: str, session_id: str, requested_signal: ProcessSignal
    ) -> SessionSignalResult:
        session = self._sessions.get(session_id)
        if session is None:
            return SessionSignalResult(
                request_id=request_id, session_id=session_id, kind="command",
                signal=requested_signal, rejected=True, error="session not found",
            )
        if isinstance(session.process, NativeJobSession):
            return SessionSignalResult(
                request_id=request_id, session_id=session_id, kind="command",
                signal=requested_signal, pid=session.process.pid,
                create_time_ms=session.create_time_ms, rejected=True,
                error="native Windows session signals are unavailable; use session cancel",
            )
        if session.state != "running" or session.process.returncode is not None:
            return SessionSignalResult(
                request_id=request_id, session_id=session_id, kind="command",
                signal=requested_signal, pid=session.process.pid,
                create_time_ms=session.create_time_ms, rejected=True,
                error="session is not running",
            )
        actual_create_time_ms = process_create_time_ms(session.process.pid)
        if session.create_time_ms is None or actual_create_time_ms != session.create_time_ms:
            return SessionSignalResult(
                request_id=request_id, session_id=session_id, kind="command",
                signal=requested_signal, pid=session.process.pid,
                create_time_ms=session.create_time_ms, rejected=True,
                error="session process identity changed or is unreadable",
            )
        signal_value = process_signal_value(requested_signal)
        if signal_value is None:
            return SessionSignalResult(
                request_id=request_id, session_id=session_id, kind="command",
                signal=requested_signal, pid=session.process.pid,
                create_time_ms=session.create_time_ms, rejected=True,
                error=f"signal is unavailable on this platform: {requested_signal}",
            )
        try:
            if os.name == "posix":
                os.killpg(session.process.pid, signal_value)
            else:
                session.process.send_signal(signal_value)
        except ProcessLookupError:
            return SessionSignalResult(
                request_id=request_id, session_id=session_id, kind="command",
                signal=requested_signal, pid=session.process.pid,
                create_time_ms=session.create_time_ms, rejected=True,
                error="session process no longer exists",
            )
        except PermissionError:
            return SessionSignalResult(
                request_id=request_id, session_id=session_id, kind="command",
                signal=requested_signal, pid=session.process.pid,
                create_time_ms=session.create_time_ms, rejected=True,
                error="permission denied",
            )
        return SessionSignalResult(
            request_id=request_id, session_id=session_id, kind="command",
            signal=requested_signal, pid=session.process.pid,
            create_time_ms=session.create_time_ms, signal_sent=True,
        )

    async def cancel(self, request_id: str, session_id: str) -> CommandSessionSnapshot:
        session = self._sessions.get(session_id)
        if session is None:
            return self._error_snapshot(request_id, session_id, "session not found")
        if session.state != "running" or session.task is None:
            return self._snapshot(request_id, session)
        if session.process.returncode is not None:
            await asyncio.shield(session.task)
            return self._snapshot(request_id, session)

        session.cancel_requested = True
        await self._terminate_process(session)
        await asyncio.shield(session.task)
        return self._snapshot(request_id, session)

    async def discard(self, request_id: str, session_id: str) -> CommandSessionDiscardResult:
        async with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return CommandSessionDiscardResult(
                    request_id=request_id,
                    session_id=session_id,
                    rejected=True,
                    error="session not found",
                )
            if session.state == "running":
                return CommandSessionDiscardResult(
                    request_id=request_id,
                    session_id=session_id,
                    rejected=True,
                    error="running session cannot be discarded",
                )
            self._sessions.pop(session_id, None)
        return CommandSessionDiscardResult(
            request_id=request_id,
            session_id=session_id,
            discarded=True,
        )

    async def cancel_all(self) -> None:
        running = [
            session.session_id for session in self._sessions.values() if session.state == "running"
        ]
        if running:
            await asyncio.gather(
                *(self.cancel("disconnect", session_id) for session_id in running),
                return_exceptions=True,
            )
