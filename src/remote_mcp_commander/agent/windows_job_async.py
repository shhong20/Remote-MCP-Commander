"""Internal asyncio polling adapter for Windows Job-owned standard streams."""
from __future__ import annotations

import asyncio
import ctypes
import os
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from remote_mcp_commander.agent.windows_job import WindowsJob
from remote_mcp_commander.agent.windows_job_input import NativeInputResult, NativeInputWriter
from remote_mcp_commander.agent.windows_job_pipes import JobProcessPipes, create_in_job_with_pipes

_POLL_SECONDS = 0.01
_READ_CHUNK = 65536
_CLEANUP_SECONDS = 5.0
_PIPE_EOF_ERRORS = {109, 232}


@dataclass
class _Capture:
    limit: int
    data: bytearray = field(default_factory=bytearray)
    truncated: bool = False
    eof: bool = False

    def append(self, chunk: bytes) -> None:
        remaining = max(0, self.limit - len(self.data))
        self.data.extend(chunk[:remaining])
        self.truncated |= len(chunk) > remaining


@dataclass(frozen=True)
class NativeJobResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    stdout_truncated: bool
    stderr_truncated: bool
    timed_out: bool


class _PipeReader:
    """Single reader per pipe; never block waiting for a writer to produce data."""

    def __init__(self) -> None:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self._peek = kernel.PeekNamedPipe
        self._peek.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        self._peek.restype = wintypes.BOOL

    def drain_once(self, stream: BinaryIO, capture: _Capture) -> None:
        if capture.eof:
            return
        import msvcrt

        available = wintypes.DWORD()
        handle = msvcrt.get_osfhandle(stream.fileno())
        if not self._peek(handle, None, 0, None, ctypes.byref(available), None):
            error = ctypes.get_last_error()
            if error in _PIPE_EOF_ERRORS:
                capture.eof = True
                return
            raise ctypes.WinError(error)
        if available.value:
            chunk = stream.read(min(available.value, _READ_CHUNK))
            if not chunk:
                capture.eof = True
            else:
                capture.append(chunk)


class NativeJobSession:
    """Own the job and its streams from synchronous creation to async cleanup."""

    stdin = None  # Only argument-free read-only profiles are supported for now.

    def __init__(
        self, executable: Path, args: list[str], *, interactive: bool = False
    ) -> None:
        if os.name != "nt":
            raise OSError("Windows Job capture is unavailable")
        self.job = WindowsJob()
        self._input: NativeInputWriter | None = None
        try:
            self.pipes: JobProcessPipes = create_in_job_with_pipes(self.job, executable, args)
            if interactive:
                self._input = NativeInputWriter(self.pipes.stdin)
            else:
                self.pipes.stdin.close()
        except BaseException:
            try:
                self.job.close()
            finally:
                if hasattr(self, "pipes"):
                    self.pipes.close()
            raise
        self.pid = self.pipes.process.pid
        self.returncode: int | None = None

    async def write_input(self, data: bytes, *, timeout_s: float) -> NativeInputResult:
        if self._input is None:
            return NativeInputResult(0, closed=True)
        try:
            return await self._input.write(data, timeout_s=timeout_s)
        except asyncio.CancelledError:
            # A cancelled partial write must not leave a live command consuming input.
            self.terminate()
            raise

    def close_input(self) -> None:
        self.pipes.stdin.close()

    def terminate(self) -> None:
        try:
            self.job.close()
        finally:
            self.close_input()

    def close(self) -> None:
        try:
            self.job.close()
        finally:
            self.pipes.close()

    async def capture(
        self,
        *,
        timeout_s: float,
        max_output_bytes: int,
        progress: Callable[[_Capture, _Capture], None] | None = None,
    ) -> NativeJobResult:
        if not 0 < timeout_s <= 3600 or not 0 < max_output_bytes <= 262144:
            raise ValueError("invalid native capture bounds")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_s
        stdout = _Capture(max_output_bytes)
        stderr = _Capture(max_output_bytes)
        reader = _PipeReader()

        def drain() -> None:
            reader.drain_once(self.pipes.stdout, stdout)
            reader.drain_once(self.pipes.stderr, stderr)
            if progress is not None:
                progress(stdout, stderr)

        timed_out = False
        try:
            while True:
                drain()
                self.returncode = self.pipes.process.wait(0)
                if self.returncode is not None:
                    break
                if loop.time() >= deadline:
                    timed_out = True
                    break
                await asyncio.sleep(_POLL_SECONDS)
        finally:
            self.terminate()

        cleanup_deadline = loop.time() + _CLEANUP_SECONDS
        while True:
            drain()
            self.returncode = self.pipes.process.wait(0)
            if self.returncode is not None and stdout.eof and stderr.eof:
                return NativeJobResult(
                    self.returncode, bytes(stdout.data), bytes(stderr.data),
                    stdout.truncated, stderr.truncated, timed_out,
                )
            if loop.time() >= cleanup_deadline:
                raise TimeoutError("Windows Job output cleanup did not finish")
            await asyncio.sleep(_POLL_SECONDS)


async def run_job_capture(
    executable: Path,
    args: list[str],
    *,
    timeout_s: float,
    max_output_bytes: int,
) -> NativeJobResult:
    """Capture a locally validated one-shot command, without a shell fallback."""
    if not 0 < timeout_s <= 3600 or not 0 < max_output_bytes <= 262144:
        raise ValueError("invalid native capture bounds")
    session = NativeJobSession(executable, args)
    try:
        return await session.capture(timeout_s=timeout_s, max_output_bytes=max_output_bytes)
    finally:
        session.close()
