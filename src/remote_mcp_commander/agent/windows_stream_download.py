"""Bounded, handle-owned Windows streaming downloads."""
from __future__ import annotations

import ctypes
import hashlib
import time
from contextlib import ExitStack
from ctypes import wintypes
from pathlib import Path

from remote_mcp_commander.agent.windows_file_handles import (
    _read_prefix,
    open_verified_file,
)

CHUNK_BYTES = 262144
MAX_STREAM_BYTES = 1073741824
_HASH_DEADLINE_S = 90.0


class WindowsStreamDownload:
    """A single-owner live file with per-block hashes and a pinned handle.

    All calls must be serialized by the owner. No path-based reopening.
    """

    def __init__(self, raw: str, root: Path, *, max_bytes: int) -> None:
        if not 1 <= max_bytes <= MAX_STREAM_BYTES:
            raise ValueError("invalid Windows streaming limit")
        self._stack = ExitStack()
        self.closed = False
        try:
            kernel, handle, path, identity, revalidate = self._stack.enter_context(
                open_verified_file(raw, root)
            )
            self._kernel = kernel
            self._handle = handle
            self._revalidate = revalidate
            self.path = path
            self.size = identity.size
            if self.size > max_bytes:
                raise ValueError("file exceeds transfer size limit")
            seek = kernel.SetFilePointerEx
            seek.argtypes = [
                wintypes.HANDLE, ctypes.c_longlong,
                ctypes.POINTER(ctypes.c_longlong), wintypes.DWORD,
            ]
            seek.restype = wintypes.BOOL
            self._seek = seek
            digest = hashlib.sha256()
            hashes: list[bytes] = []
            deadline = time.monotonic() + _HASH_DEADLINE_S
            for offset in range(0, self.size, CHUNK_BYTES):
                if time.monotonic() >= deadline:
                    raise TimeoutError("Windows download hash deadline exceeded")
                data = self._read_at(offset, min(CHUNK_BYTES, self.size - offset))
                digest.update(data)
                hashes.append(hashlib.sha256(data).digest())
            self._revalidate()
            self.sha256 = digest.hexdigest()
            self._hashes = tuple(hashes)
        except BaseException:
            self.close()
            raise

    def _read_at(self, offset: int, length: int) -> bytes:
        position = ctypes.c_longlong()
        if not self._seek(self._handle, offset, ctypes.byref(position), 0):
            raise ctypes.WinError(ctypes.get_last_error())
        if position.value != offset:
            raise OSError("Windows download seek mismatch")
        data = _read_prefix(self._kernel, self._handle, length)
        if len(data) != length:
            raise OSError("Windows download file changed")
        return data

    def read(self, offset: int, length: int) -> bytes:
        if self.closed:
            raise ValueError("Windows download is closed")
        if not 0 <= offset <= self.size or not 0 <= length <= CHUNK_BYTES:
            raise ValueError("invalid Windows download bounds")
        if offset + length > self.size:
            raise ValueError("Windows download range exceeds file")
        self._revalidate()
        if not length:
            return b""
        first = offset // CHUNK_BYTES
        last = (offset + length - 1) // CHUNK_BYTES
        data = bytearray()
        for index in range(first, last + 1):
            start = index * CHUNK_BYTES
            block = self._read_at(start, min(CHUNK_BYTES, self.size - start))
            if hashlib.sha256(block).digest() != self._hashes[index]:
                raise ValueError("Windows download content changed")
            data.extend(block)
        self._revalidate()
        relative = offset - first * CHUNK_BYTES
        return bytes(data[relative:relative + length])

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self._stack.close()
