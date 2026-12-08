"""Isolated native Windows create-only upload; not a remote dispatch handler."""
from __future__ import annotations

import ctypes
import hashlib
import re
import secrets
import stat
from contextlib import ExitStack
from ctypes import wintypes
from pathlib import Path

from remote_mcp_commander.agent.windows_file_handles import (
    _final_path,
    _identity,
    _kernel32,
    _open_handle,
    _read_prefix,
)
from remote_mcp_commander.agent.windows_paths import (
    parse_local_windows_path,
    resolve_existing_windows_path,
)

MAX_UPLOAD_BYTES = 16 * 1048576
CHUNK_BYTES = 262144
_CREATE_NEW = 1
_GENERIC_READ_WRITE_DELETE = 0xC0010000
_OPEN_REPARSE_POINT = 0x00200000
_INVALID_HANDLE = ctypes.c_void_p(-1).value
_FILE_RENAME_INFO = 3
_FILE_DISPOSITION_INFO = 4


class _RenameInfo(ctypes.Structure):
    _fields_ = [
        ("flags", wintypes.DWORD),
        ("root", wintypes.HANDLE),
        ("name_bytes", wintypes.DWORD),
        ("name", wintypes.WCHAR * 1),
    ]


def _directory_key(info):
    return info.volume, info.index, info.attributes


class WindowsNewFileUpload:
    """Stage an exclusive file and publish without replacing any existing name.

    Calls are serialized by the owner. Protected operator-controlled roots
    are required. Process termination may leave an unpublished staging file.
    """

    def __init__(self, raw: str, root: Path, *, size: int, sha256: str) -> None:
        if not 0 <= size <= MAX_UPLOAD_BYTES:
            raise ValueError("invalid Windows upload size")
        if not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise ValueError("invalid upload SHA-256")
        self.size = size
        self.sha256 = sha256
        self.received = 0
        self.closed = False
        self.committed = False
        self._stack = ExitStack()
        self._handle = None
        self._directories = []
        self._kernel = _kernel32()
        try:
            self._prepare(raw, root)
        except BaseException:
            self.close()
            raise

    def _prepare(self, raw: str, root: Path) -> None:
        lexical = parse_local_windows_path(raw)
        base = resolve_existing_windows_path(str(root))
        if base == base.parent or not base.is_dir():
            raise PermissionError("upload root must be a non-volume directory")
        if lexical.parts[:len(base.parts)] != base.parts or len(lexical.parts) <= len(base.parts):
            raise PermissionError("upload target is outside configured root")
        parent = resolve_existing_windows_path(str(lexical.parent))
        if parent.parts != lexical.parent.parts or not parent.is_dir():
            raise PermissionError("upload parent is not a verified directory")
        self.path = parent / lexical.name
        # Hold non-delete-sharing handles for every directory inside this root.
        for depth in range(len(base.parts), len(parent.parts) + 1):
            directory = Path(*parent.parts[:depth])
            handle = self._stack.enter_context(
                _open_handle(self._kernel, directory, directory=True)
            )
            info = _identity(self._kernel, handle)
            if (
                not info.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
                or _final_path(self._kernel, handle).parts != directory.parts
                or self._directories and info.volume != self._directories[0][2][0]
            ):
                raise PermissionError("upload directory handle mismatch")
            self._directories.append((directory, handle, _directory_key(info)))
        self._check_directories()
        if self.path.exists() or self.path.is_symlink():
            raise FileExistsError("upload target already exists")

        self.stage = parent / (".remote-mcp-stage-" + secrets.token_hex(16) + ".tmp")
        kernel = self._kernel
        handle = kernel.CreateFileW(
            str(self.stage), _GENERIC_READ_WRITE_DELETE, 0, None,
            _CREATE_NEW, _OPEN_REPARSE_POINT, None,
        )
        if handle is None or handle == _INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())
        self._handle = handle
        self._set_info = kernel.SetFileInformationByHandle
        self._set_info.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ]
        self._set_info.restype = wintypes.BOOL
        self._seek = kernel.SetFilePointerEx
        self._seek.argtypes = [
            wintypes.HANDLE, ctypes.c_longlong,
            ctypes.POINTER(ctypes.c_longlong), wintypes.DWORD,
        ]
        self._seek.restype = wintypes.BOOL
        self._write = kernel.WriteFile
        self._write.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
        ]
        self._write.restype = wintypes.BOOL
        self._flush = kernel.FlushFileBuffers
        self._flush.argtypes = [wintypes.HANDLE]
        self._flush.restype = wintypes.BOOL
        self._stage_identity = _identity(kernel, handle)
        self._check_stage(0)

    def _check_directories(self) -> None:
        for path, handle, identity in self._directories:
            if (
                _directory_key(_identity(self._kernel, handle)) != identity
                or _final_path(self._kernel, handle).parts != path.parts
            ):
                raise PermissionError("upload directory changed")

    def _check_stage(self, expected_size: int) -> None:
        self._check_directories()
        info = _identity(self._kernel, self._handle)
        if (
            (info.volume, info.index) != (
                self._stage_identity.volume, self._stage_identity.index,
            )
            or info.volume != self._directories[0][2][0]
            or info.links != 1
            or info.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
            or info.size != expected_size
            or _final_path(self._kernel, self._handle).parts != self.stage.parts
        ):
            raise PermissionError("upload staging file changed")

    def _seek_to(self, offset: int) -> None:
        position = ctypes.c_longlong()
        if not self._seek(self._handle, offset, ctypes.byref(position), 0):
            raise ctypes.WinError(ctypes.get_last_error())
        if position.value != offset:
            raise OSError("upload seek mismatch")

    def write(self, offset: int, data: bytes) -> int:
        if self.closed or self.committed:
            raise ValueError("upload is closed")
        if not 0 <= offset <= self.received or len(data) > CHUNK_BYTES:
            raise ValueError("invalid upload chunk offset or size")
        if offset + len(data) > self.size:
            raise ValueError("upload exceeds declared size")
        self._check_stage(self.received)
        self._seek_to(offset)
        if offset < self.received:
            if offset + len(data) > self.received:
                raise ValueError("overlapping upload chunk")
            if _read_prefix(self._kernel, self._handle, len(data)) != data:
                raise ValueError("replayed upload chunk differs")
            return self.received
        if data:
            buffer = ctypes.create_string_buffer(data)
            written = wintypes.DWORD()
            if not self._write(
                self._handle, buffer, len(data), ctypes.byref(written), None,
            ) or written.value != len(data):
                self.close()
                raise OSError("incomplete Windows staging write")
        self.received += len(data)
        self._check_stage(self.received)
        return self.received

    def finish(self) -> str:
        if self.closed or self.committed:
            raise ValueError("upload is closed")
        if self.received != self.size:
            raise ValueError("upload incomplete")
        try:
            self._check_stage(self.size)
            if not self._flush(self._handle):
                raise ctypes.WinError(ctypes.get_last_error())
            self._seek_to(0)
            digest = hashlib.sha256()
            remaining = self.size
            while remaining:
                data = _read_prefix(self._kernel, self._handle, min(CHUNK_BYTES, remaining))
                if not data:
                    raise OSError("upload staging read incomplete")
                digest.update(data)
                remaining -= len(data)
            if not secrets.compare_digest(digest.hexdigest(), self.sha256):
                raise ValueError("uploaded SHA-256 does not match")
            self._check_stage(self.size)
            # FILE_RENAME_INFO uses an absolute name with a null RootDirectory.
            # ReplaceIfExists/flags are zero: the OS rejects an existing target.
            encoded = str(self.path).encode("utf-16-le")
            name_offset = _RenameInfo.name.offset
            buffer = ctypes.create_string_buffer(
                max(ctypes.sizeof(_RenameInfo), name_offset + len(encoded) + 2)
            )
            info = _RenameInfo.from_buffer(buffer)
            info.flags = 0
            info.root = None
            info.name_bytes = len(encoded)
            ctypes.memmove(ctypes.addressof(buffer) + name_offset, encoded, len(encoded))
            if not self._set_info(self._handle, _FILE_RENAME_INFO, buffer, len(buffer)):
                raise ctypes.WinError(ctypes.get_last_error())
            self._check_directories()
            if _final_path(self._kernel, self._handle).parts != self.path.parts:
                raise PermissionError("published upload path mismatch")
            self.committed = True
            return self.sha256
        finally:
            self.close()

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            if self._handle is not None:
                try:
                    if not self.committed:
                        # Delete only the exclusively owned staging handle,
                        # never a caller-supplied pathname.
                        delete = ctypes.c_ubyte(1)
                        if not self._set_info(
                            self._handle, _FILE_DISPOSITION_INFO,
                            ctypes.byref(delete), ctypes.sizeof(delete),
                        ):
                            raise ctypes.WinError(ctypes.get_last_error())
                finally:
                    self._kernel.CloseHandle(self._handle)
                    self._handle = None
        finally:
            self._stack.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
