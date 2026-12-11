"""Isolated, bounded Windows read-only file handle validation."""
from __future__ import annotations

import ctypes
import hashlib
import os
import stat
from contextlib import contextmanager
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_paths import (
    parse_local_windows_path,
    resolve_existing_windows_path,
)

_GENERIC_READ = 0x80000000
_FILE_READ_ATTRIBUTES = 0x80
_FILE_SHARE_READ = 1
_FILE_SHARE_WRITE = 2
_OPEN_EXISTING = 3
_OPEN_REPARSE_POINT = 0x00200000
_BACKUP_SEMANTICS = 0x02000000
_INVALID_HANDLE = ctypes.c_void_p(-1).value
_FILE_TYPE_DISK = 1
_MAX_READ = 1048576
MAX_DOWNLOAD_SNAPSHOT_BYTES = 16 * _MAX_READ


class _FileInformation(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", wintypes.FILETIME),
        ("ftLastAccessTime", wintypes.FILETIME),
        ("ftLastWriteTime", wintypes.FILETIME),
        *[(name, wintypes.DWORD) for name in (
            "dwVolumeSerialNumber", "nFileSizeHigh", "nFileSizeLow",
            "nNumberOfLinks", "nFileIndexHigh", "nFileIndexLow",
        )],
    ]


@dataclass(frozen=True)
class FileIdentity:
    volume: int
    index: int
    size: int
    links: int
    attributes: int
    modified_ticks: int


@dataclass(frozen=True)
class VerifiedRead:
    path: str
    identity: FileIdentity
    data: bytes
    eof: bool
    sha256: str


def _kernel32():
    if os.name != "nt":
        raise OSError("Windows file handles are unavailable")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    signatures = {
        "CreateFileW": (
            [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
             wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE], wintypes.HANDLE,
        ),
        "CloseHandle": ([wintypes.HANDLE], wintypes.BOOL),
        "GetFileType": ([wintypes.HANDLE], wintypes.DWORD),
        "GetFileInformationByHandle": (
            [wintypes.HANDLE, ctypes.POINTER(_FileInformation)], wintypes.BOOL,
        ),
        "GetFinalPathNameByHandleW": (
            [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD], wintypes.DWORD,
        ),
        "ReadFile": (
            [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
             ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p], wintypes.BOOL,
        ),
    }
    for name, (arguments, result) in signatures.items():
        function = getattr(kernel, name)
        function.argtypes = arguments
        function.restype = result
    return kernel


@contextmanager
def _open_handle(
    kernel, path: Path, *, directory: bool, list_entries: bool = False,
    read_security: bool = False,
):
    access = _FILE_READ_ATTRIBUTES if directory else _GENERIC_READ
    if read_security:
        access |= 0x00020000  # READ_CONTROL
    if list_entries:
        access |= 1  # FILE_LIST_DIRECTORY
    share = _FILE_SHARE_READ | _FILE_SHARE_WRITE if directory else _FILE_SHARE_READ
    flags = _OPEN_REPARSE_POINT | (_BACKUP_SEMANTICS if directory else 0)
    handle = kernel.CreateFileW(str(path), access, share, None, _OPEN_EXISTING, flags, None)
    if handle is None or handle == _INVALID_HANDLE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield handle
    finally:
        if not kernel.CloseHandle(handle):
            raise ctypes.WinError(ctypes.get_last_error())


def _file_information(kernel, handle: int) -> _FileInformation:
    if kernel.GetFileType(handle) != _FILE_TYPE_DISK:
        raise PermissionError("not a disk file handle")
    info = _FileInformation()
    if not kernel.GetFileInformationByHandle(handle, ctypes.byref(info)):
        raise ctypes.WinError(ctypes.get_last_error())
    if info.dwFileAttributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PermissionError("reparse point handle is not permitted")
    return info


def _identity_from_information(info: _FileInformation) -> FileIdentity:
    return FileIdentity(
        info.dwVolumeSerialNumber,
        (info.nFileIndexHigh << 32) | info.nFileIndexLow,
        (info.nFileSizeHigh << 32) | info.nFileSizeLow,
        info.nNumberOfLinks,
        info.dwFileAttributes,
        (info.ftLastWriteTime.dwHighDateTime << 32) | info.ftLastWriteTime.dwLowDateTime,
    )


def _identity(kernel, handle: int) -> FileIdentity:
    return _identity_from_information(_file_information(kernel, handle))

def _final_path(kernel, handle: int) -> Path:
    buffer = ctypes.create_unicode_buffer(32768)
    size = kernel.GetFinalPathNameByHandleW(handle, buffer, len(buffer), 0)
    if not 0 < size < len(buffer):
        raise OSError("unable to obtain normalized file handle path")
    value = buffer.value
    if not value.startswith("\\\\?\\"):
        raise PermissionError("unexpected normalized Windows handle path")
    return Path(parse_local_windows_path(value[4:]))


def _read_prefix(kernel, handle: int, limit: int) -> bytes:
    data = bytearray()
    while len(data) < limit:
        length = min(65536, limit - len(data))
        buffer = ctypes.create_string_buffer(length)
        read = wintypes.DWORD()
        if not kernel.ReadFile(handle, buffer, length, ctypes.byref(read), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if not read.value:
            break
        data.extend(buffer.raw[:read.value])
    return bytes(data)


def read_verified_windows_file(
    raw: str, root: Path, *, max_bytes: int, max_file_bytes: int = _MAX_READ,
    offset: int = 0,
) -> VerifiedRead:
    """Read one existing regular file from the same handle that was validated.

    This primitive is not a race-free filesystem sandbox or a remote API.
    It rejects multiply linked files and does not grant write/delete sharing.
    The configured root must be protected from untrusted directory changes.
    """
    if not 1 <= max_bytes <= _MAX_READ or not 1 <= max_file_bytes <= _MAX_READ or offset < 0:
        raise ValueError("invalid native read limit")
    return _read_verified(raw, root, max_bytes=max_bytes, max_file_bytes=max_file_bytes,
                          offset=offset)


@dataclass(frozen=True)
class VerifiedTail:
    path: str
    size: int
    data: bytes
    position: int
    starts_at_boundary: bool


def read_verified_windows_tail(raw: str, root: Path, *, max_bytes: int) -> VerifiedTail:
    """Read a bounded suffix and at most one boundary byte from a verified handle.

    Unlike a small full-file read, the file itself may exceed the scan limit.
    Keep the existing no-write/no-delete sharing and identity revalidation.
    """
    if not 1 <= max_bytes <= _MAX_READ:
        raise ValueError("invalid native tail limit")
    with open_verified_file(raw, root) as (kernel, handle, path, before, revalidate):
        position = max(0, before.size - max_bytes)
        start = max(0, position - 1)
        seek = kernel.SetFilePointerEx
        seek.argtypes = [
            wintypes.HANDLE, ctypes.c_longlong,
            ctypes.POINTER(ctypes.c_longlong), wintypes.DWORD,
        ]
        seek.restype = wintypes.BOOL
        actual = ctypes.c_longlong()
        if not seek(handle, start, ctypes.byref(actual), 0):
            raise ctypes.WinError(ctypes.get_last_error())
        if actual.value != start:
            raise OSError("Windows tail seek mismatch")
        length = before.size - start
        data = _read_prefix(kernel, handle, length)
        if len(data) != length:
            raise PermissionError("file size changed during tail read")
        revalidate()
        starts_at_boundary = position == 0 or data[:1] == b"\n"
        if position:
            data = data[1:]
        return VerifiedTail(str(path), before.size, data, position, starts_at_boundary)


def read_verified_download_snapshot(
    raw: str, root: Path, *, max_file_bytes: int,
) -> VerifiedRead:
    """Return a bounded immutable download snapshot, separate from small reads."""
    if not 1 <= max_file_bytes <= MAX_DOWNLOAD_SNAPSHOT_BYTES:
        raise ValueError("invalid native download size limit")
    return _read_verified(
        raw, root, max_bytes=max_file_bytes, max_file_bytes=max_file_bytes, offset=0,
    )


@contextmanager
def open_verified_file(raw: str, root: Path, *, allow_root_metadata_changes: bool = False):
    """Own both checked handles until the caller exits.

    Local staging may change directory timestamps. Only that caller may opt out
    of the root metadata comparison; root identity and path remain checked.
    """
    kernel = _kernel32()
    base = resolve_existing_windows_path(str(root))
    candidate = resolve_existing_windows_path(raw)
    if base == base.parent or not base.is_dir():
        raise PermissionError("root must be a non-volume directory")
    if candidate.parts[:len(base.parts)] != base.parts or candidate == base:
        raise PermissionError("file is outside configured root")
    with _open_handle(kernel, base, directory=True) as root_handle:
        root_info = _identity(kernel, root_handle)
        root_path = _final_path(kernel, root_handle)
        if root_path.parts != base.parts or not (
            root_info.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
        ):
            raise PermissionError("root handle does not match configured directory")
        with _open_handle(kernel, candidate, directory=False) as file_handle:
            before = _identity(kernel, file_handle)
            path = _final_path(kernel, file_handle)
            if (
                path.parts != candidate.parts
                or path.parts[:len(root_path.parts)] != root_path.parts
                or before.volume != root_info.volume
                or before.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
                or before.links != 1
            ):
                raise PermissionError("file handle is outside the verified single-link scope")
            def revalidate() -> None:
                after = _identity(kernel, file_handle)
                current_root = _identity(kernel, root_handle)
                root_changed = current_root != root_info
                if allow_root_metadata_changes:
                    root_changed = (
                        current_root.volume, current_root.index, current_root.attributes,
                    ) != (root_info.volume, root_info.index, root_info.attributes)
                if (
                    after != before or _final_path(kernel, file_handle).parts != path.parts
                    or root_changed
                    or _final_path(kernel, root_handle).parts != root_path.parts
                ):
                    raise PermissionError("file or root changed during read")
            yield kernel, file_handle, path, before, revalidate


def _read_verified(
    raw: str, root: Path, *, max_bytes: int, max_file_bytes: int, offset: int,
) -> VerifiedRead:
    with open_verified_file(raw, root) as (kernel, handle, path, before, revalidate):
        if before.size > max_file_bytes:
            raise ValueError("file exceeds size limit")
        if offset > before.size:
            raise ValueError("offset exceeds file size")
        data = _read_prefix(kernel, handle, before.size)
        if len(data) != before.size:
            raise PermissionError("file size changed during read")
        revalidate()
        page = data[offset:offset + max_bytes]
        return VerifiedRead(
            str(path), before, page, offset + len(page) >= before.size,
            hashlib.sha256(data).hexdigest(),
        )
