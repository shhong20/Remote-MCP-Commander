"""Bounded, opt-in Windows stdin polling for internal Job session fixtures."""
from __future__ import annotations

import asyncio
import ctypes
import os
from ctypes import wintypes
from dataclasses import dataclass
from typing import BinaryIO

_PIPE_NOWAIT = 1
_PIPE_CLOSED_ERRORS = {109, 232, 233}
_MAX_INPUT_BYTES = 16384
_WRITE_CHUNK = 4096
_POLL_SECONDS = 0.01


@dataclass(frozen=True)
class NativeInputResult:
    accepted_bytes: int
    timed_out: bool = False
    closed: bool = False


class NativeInputWriter:
    """Single owner of an existing binary write pipe, with bounded poll writes.

    Uses PIPE_NOWAIT compatibility mode, not overlapped I/O. If the OS cannot
    enable that mode, initialization fails rather than using blocking writes.
    """

    def __init__(self, stream: BinaryIO) -> None:
        if os.name != "nt":
            raise OSError("Windows native input is unavailable")
        import msvcrt

        self._stream = stream
        self._handle = msvcrt.get_osfhandle(stream.fileno())
        self._busy = False
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        set_state = kernel.SetNamedPipeHandleState
        set_state.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p, ctypes.c_void_p,
        ]
        set_state.restype = wintypes.BOOL
        mode = wintypes.DWORD(_PIPE_NOWAIT)
        if not set_state(self._handle, ctypes.byref(mode), None, None):
            raise ctypes.WinError(ctypes.get_last_error())
        self._write = kernel.WriteFile
        self._write.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
        ]
        self._write.restype = wintypes.BOOL

    @property
    def closed(self) -> bool:
        return self._stream.closed

    def close(self) -> None:
        self._stream.close()

    async def write(self, data: bytes, *, timeout_s: float) -> NativeInputResult:
        if not 0 < timeout_s <= 10 or len(data) > _MAX_INPUT_BYTES:
            raise ValueError("invalid native input bounds")
        if self._busy:
            raise RuntimeError("another native input write is active")
        self._busy = True
        sent = 0
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_s
        try:
            while sent < len(data):
                if self.closed:
                    return NativeInputResult(sent, closed=True)
                if loop.time() >= deadline:
                    return NativeInputResult(sent, timed_out=True)
                chunk = data[sent:sent + _WRITE_CHUNK]
                buffer = ctypes.create_string_buffer(chunk)
                written = wintypes.DWORD()
                if not self._write(
                    self._handle, ctypes.cast(buffer, ctypes.c_void_p), len(chunk),
                    ctypes.byref(written), None,
                ):
                    error = ctypes.get_last_error()
                    if error in _PIPE_CLOSED_ERRORS:
                        self.close()
                        return NativeInputResult(sent, closed=True)
                    raise ctypes.WinError(error)
                if written.value > len(chunk):
                    raise OSError("invalid native pipe write count")
                sent += written.value
                if sent < len(data):
                    await asyncio.sleep(_POLL_SECONDS)
            return NativeInputResult(sent, closed=self.closed)
        finally:
            self._busy = False
