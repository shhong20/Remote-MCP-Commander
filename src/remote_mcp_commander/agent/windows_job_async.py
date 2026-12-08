"""Internal asyncio polling adapter for Windows Job-owned standard streams."""
from __future__ import annotations

import asyncio
import ctypes
import os
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from remote_mcp_commander.agent.windows_job import WindowsJob
from remote_mcp_commander.agent.windows_job_pipes import create_in_job_with_pipes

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


async def run_job_capture(
    executable: Path,
    args: list[str],
    *,
    timeout_s: float,
    max_output_bytes: int,
) -> NativeJobResult:
    """Run a locally validated executable; this is not a remote tool entrypoint.

    Close stdin for this one-shot adapter. Drain both output channels fairly
    and retain only bounded bytes. Close the job on every exit path, including
    coroutine cancellation, before closing the pipes. No worker thread waits
    on a pipe read. Process creation itself is still a synchronous OS call.
    """
    if os.name != "nt":
        raise OSError("Windows Job capture is unavailable")
    if not 0 < timeout_s <= 3600 or not 0 < max_output_bytes <= 262144:
        raise ValueError("invalid native capture bounds")
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_s
    stdout = _Capture(max_output_bytes)
    stderr = _Capture(max_output_bytes)
    reader = _PipeReader()
    with WindowsJob() as job:
        with create_in_job_with_pipes(job, executable, args) as pipes:
            timed_out = False
            try:
                pipes.stdin.close()
                while True:
                    reader.drain_once(pipes.stdout, stdout)
                    reader.drain_once(pipes.stderr, stderr)
                    if pipes.process.wait(0) is not None:
                        break
                    if loop.time() >= deadline:
                        timed_out = True
                        break
                    await asyncio.sleep(_POLL_SECONDS)
            finally:
                # Also terminate any descendants that outlive their parent.
                job.close()

            # Read the remaining buffered bytes after termination. A leaked
            # writer handle must not hold the coroutine indefinitely.
            cleanup_deadline = loop.time() + _CLEANUP_SECONDS
            while True:
                reader.drain_once(pipes.stdout, stdout)
                reader.drain_once(pipes.stderr, stderr)
                returncode = pipes.process.wait(0)
                if returncode is not None and stdout.eof and stderr.eof:
                    return NativeJobResult(
                        returncode, bytes(stdout.data), bytes(stderr.data),
                        stdout.truncated, stderr.truncated, timed_out,
                    )
                if loop.time() >= cleanup_deadline:
                    raise TimeoutError("Windows Job output cleanup did not finish")
                await asyncio.sleep(_POLL_SECONDS)
