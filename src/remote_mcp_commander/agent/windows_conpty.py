"""Local native ConPTY lifecycle and bounded output; no remote dispatch."""
from __future__ import annotations

import ctypes
import os
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from ctypes import wintypes
from pathlib import Path
from threading import Lock, Thread

from remote_mcp_commander.agent.windows_job import WindowsJob
from remote_mcp_commander.agent.windows_job_input import NativeInputResult, NativeInputWriter
from remote_mcp_commander.agent.windows_job_launch import CreatedJobProcess, create_in_job

_MAX_OUTPUT = 262144
_MAX_INPUT = 16384


class _Coord(ctypes.Structure):
    _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]


def _size(columns: int, rows: int) -> _Coord:
    if not 1 <= columns <= 500 or not 1 <= rows <= 500:
        raise ValueError("ConPTY dimensions must be between 1 and 500")
    return _Coord(columns, rows)


def _kernel32():
    if os.name != "nt":
        raise OSError("Windows pseudoconsole unavailable")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreatePseudoConsole.argtypes = [
        _Coord, wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    kernel.CreatePseudoConsole.restype = ctypes.c_long
    kernel.ResizePseudoConsole.argtypes = [wintypes.HANDLE, _Coord]
    kernel.ResizePseudoConsole.restype = ctypes.c_long
    kernel.ClosePseudoConsole.argtypes = [wintypes.HANDLE]
    kernel.ClosePseudoConsole.restype = None
    return kernel


def _check_hresult(value: int) -> None:
    if value < 0:
        raise OSError(f"ConPTY HRESULT 0x{value & 0xffffffff:08x}")


class _OutputDrain:
    """One dedicated reader continues draining after the retention cap."""

    def __init__(self, fd: int, limit: int) -> None:
        self._fd = fd
        self._limit = limit
        self._data = bytearray()
        self._truncated = False
        self._error: OSError | None = None
        self._lock = Lock()
        self._thread = Thread(target=self._read, name="conpty-output", daemon=True)

    def start(self) -> None:
        try:
            self._thread.start()
        except BaseException:
            os.close(self._fd)
            raise

    def _read(self) -> None:
        try:
            while chunk := os.read(self._fd, 4096):
                with self._lock:
                    remaining = self._limit - len(self._data)
                    self._data.extend(chunk[:remaining])
                    self._truncated |= len(chunk) > remaining
        except OSError as exc:
            self._error = exc
        finally:
            os.close(self._fd)

    def snapshot(self) -> tuple[bytes, bool]:
        with self._lock:
            return bytes(self._data), self._truncated

    def join(self) -> None:
        self._thread.join(timeout=10)
        if self._thread.is_alive():
            raise TimeoutError("ConPTY output drain did not terminate")
        if self._error is not None:
            raise OSError("ConPTY output drain failed") from self._error


class LocalConPty:
    """Single-owner local console; use only inside its owning context."""

    def __init__(
        self, kernel, handle: int, job: WindowsJob, process: CreatedJobProcess,
        drain: _OutputDrain, writer: NativeInputWriter, max_input_bytes: int,
    ) -> None:
        self._kernel = kernel
        self._handle: int | None = handle
        self._job = job
        self._process = process
        self._drain = drain
        self._writer = writer
        self._max_input_bytes = max_input_bytes

    @property
    def pid(self) -> int:
        return self._process.pid

    def in_job(self) -> bool:
        return self._process.in_job(self._job)

    def wait(self, timeout_ms: int) -> int | None:
        return self._process.wait(timeout_ms)

    def resize(self, columns: int, rows: int) -> None:
        if self._handle is None:
            raise RuntimeError("pseudoconsole is closed")
        _check_hresult(self._kernel.ResizePseudoConsole(self._handle, _size(columns, rows)))

    async def write_input(self, data: bytes, *, timeout_s: float = 2.0) -> NativeInputResult:
        """Write raw UTF-8/VT bytes, reporting acceptance rather than app consumption."""
        if not isinstance(data, bytes):
            raise TypeError("ConPTY input must be bytes")
        if len(data) > self._max_input_bytes or not 0 < timeout_s <= 10:
            raise ValueError("invalid ConPTY input bounds")
        if self._handle is None or self._writer.closed or self.wait(0) is not None:
            return NativeInputResult(0, closed=True)
        return await self._writer.write(data, timeout_s=timeout_s)

    def close_input(self) -> None:
        """Close our input pipe; this is not a guaranteed console EOF or Ctrl-C."""
        self._writer.close()

    def output(self) -> tuple[bytes, bool]:
        """Retained raw UTF-8/VT bytes and truncation flag; safe after close."""
        return self._drain.snapshot()


@contextmanager
def open_local_conpty(
    executable: Path, args: list[str], *, columns: int = 80, rows: int = 24,
    max_output_bytes: int = 65536, max_input_bytes: int = 4096,
) -> Iterator[LocalConPty]:
    """Local primitive, not a shell/profile allowlist or an Agent handler.

    The caller is responsible for executable policy. No inherited environment,
    arbitrary cwd, remote dispatch or detached processes. The owning thread
    must serialize lifecycle and resize, and run input on a single event loop.
    Do not transfer the console or input writer between threads.
    """
    size = _size(columns, rows)
    if not 1 <= max_output_bytes <= _MAX_OUTPUT:
        raise ValueError("invalid ConPTY output limit")
    if not 1 <= max_input_bytes <= _MAX_INPUT:
        raise ValueError("invalid ConPTY input limit")
    kernel = _kernel32()
    import msvcrt

    with ExitStack() as lifetime:
        with ExitStack() as ends:
            input_read, input_write = os.pipe()
            ends.callback(os.close, input_read)
            try:
                input_stream = os.fdopen(input_write, "wb", buffering=0)
            except BaseException:
                os.close(input_write)
                raise
            lifetime.enter_context(input_stream)
            output_read, output_write = os.pipe()
            ends.callback(os.close, output_write)
            # Python's pipe descriptors are non-inheritable. Start draining
            # before native console creation, and keep draining during teardown.
            drain = _OutputDrain(output_read, max_output_bytes)
            drain.start()
            lifetime.callback(drain.join)
            handle = wintypes.HANDLE()
            _check_hresult(kernel.CreatePseudoConsole(
                size, msvcrt.get_osfhandle(input_read), msvcrt.get_osfhandle(output_write),
                0, ctypes.byref(handle),
            ))
            if not handle.value:
                raise OSError("ConPTY returned an invalid handle")
            lifetime.callback(kernel.ClosePseudoConsole, handle.value)
            # Close the input side before ClosePseudoConsole, but never stop
            # draining output until after the native console has been closed.
            lifetime.callback(input_stream.close)
            writer = NativeInputWriter(input_stream)
            job = lifetime.enter_context(WindowsJob())
            process = lifetime.enter_context(
                create_in_job(job, executable, args, _pseudoconsole=handle.value),
            )
            if not process.in_job(job):
                raise PermissionError("ConPTY process is not owned by its job")
        # The console now owns its copies of the two communication handles.
        console = LocalConPty(
            kernel, handle.value, job, process, drain, writer, max_input_bytes,
        )
        try:
            yield console
        finally:
            console._handle = None
        # ExitStack closes process handle, then kill-on-close job, then input,
        # then HPCON and joins the reader; keep draining during console close.
