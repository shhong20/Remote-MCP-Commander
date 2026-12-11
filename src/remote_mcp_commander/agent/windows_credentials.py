"""Create-only Windows credential storage with explicit creation-time DACL."""
from __future__ import annotations

import ctypes
import secrets
import stat
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path

from remote_mcp_commander.agent.native_credentials import encode_token
from remote_mcp_commander.agent.windows_credential_acl import (
    current_user_sid,
    require_private_inheritable_sddl,
    require_private_sddl,
)
from remote_mcp_commander.agent.windows_file_handles import (
    _final_path,
    _identity,
    _kernel32,
    _open_handle,
    _read_prefix,
)
from remote_mcp_commander.agent.windows_new_upload import _RenameInfo
from remote_mcp_commander.agent.windows_paths import (
    parse_local_windows_path,
    resolve_existing_windows_path,
)
from remote_mcp_commander.agent.windows_security_metadata import (
    require_default_stream_only,
    security_descriptor_sddl,
)


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [
        ("length", wintypes.DWORD),
        ("descriptor", ctypes.c_void_p),
        ("inherit", wintypes.BOOL),
    ]


@contextmanager
def _private_security(user_sid: str, *, inheritable: bool = False):
    # A protected DACL with explicit full access for the user, SYSTEM and
    # Administrators. No inherited ACE, and the handle is non-inheritable.
    flags = "OICI" if inheritable else ""
    sddl = (
        f"O:{user_sid}D:P(A;{flags};FA;;;{user_sid})"
        f"(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)"
    )
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    convert = api.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    ]
    convert.restype = wintypes.BOOL
    descriptor = ctypes.c_void_p()
    if not convert(sddl, 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
    finally:
        kernel.LocalFree(descriptor)


@contextmanager
def _private_parent(path: Path):
    lexical = parse_local_windows_path(str(path))
    if lexical == lexical.parent:
        raise ValueError("credential filename required")
    parent = resolve_existing_windows_path(str(lexical.parent))
    if parent == parent.parent or parent.parts != lexical.parent.parts:
        raise PermissionError("credential parent path rejected")
    user_sid = current_user_sid()
    kernel = _kernel32()
    with _open_handle(kernel, parent, directory=True, read_security=True) as handle:
        original = _identity(kernel, handle)
        original_sddl = security_descriptor_sddl(handle)
        require_private_sddl(original_sddl, user_sid)

        def check_parent():
            info = _identity(kernel, handle)
            if (
                not info.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
                or (info.volume, info.index) != (original.volume, original.index)
                or _final_path(kernel, handle).parts != parent.parts
                or security_descriptor_sddl(handle) != original_sddl
            ):
                raise PermissionError("credential parent changed")

        check_parent()
        yield kernel, parent / lexical.name, original.volume, user_sid, check_parent


def _check_file(kernel, handle, path, volume, user_sid, *, expected_size=None):
    info = _identity(kernel, handle)
    if (
        info.volume != volume or info.links != 1
        or info.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
        or _final_path(kernel, handle).parts != path.parts
        or (expected_size is not None and info.size != expected_size)
    ):
        raise PermissionError("credential file identity rejected")
    require_private_sddl(security_descriptor_sddl(handle), user_sid)
    require_default_stream_only(kernel, handle)
    return info


def _set_info(kernel):
    fn = kernel.SetFileInformationByHandle
    fn.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    fn.restype = wintypes.BOOL
    return fn


def _publish(kernel, handle, path):
    encoded = str(path).encode("utf-16-le")
    offset = _RenameInfo.name.offset
    buffer = ctypes.create_string_buffer(max(ctypes.sizeof(_RenameInfo), offset + len(encoded) + 2))
    info = _RenameInfo.from_buffer(buffer)
    info.flags = 0  # Never replace an existing destination.
    info.root = None
    info.name_bytes = len(encoded)
    ctypes.memmove(ctypes.addressof(buffer) + offset, encoded, len(encoded))
    if not _set_info(kernel)(handle, 3, buffer, len(buffer)):
        raise ctypes.WinError(ctypes.get_last_error())


def create_windows_token(path: Path, token: str) -> None:
    """Publish a new token in an existing explicitly protected directory.

    This local primitive requires trusted, operator-protected ancestors and
    no concurrent modifications by the same user or privileged actors. It
    does not establish a general filesystem sandbox or rotate credentials.
    """
    data = encode_token(token)
    with _private_parent(path) as (kernel, target, volume, sid, check_parent):
        if target.exists() or target.is_symlink():
            raise FileExistsError("credential destination already exists")
        stage = target.parent / (".remote-mcp-token-" + secrets.token_hex(16))
        with _private_security(sid) as security:
            handle = kernel.CreateFileW(
                str(stage), 0xC0010000, 0, ctypes.byref(security), 1, 0x00200000, None,
            )
        if handle is None or handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        published = False
        try:
            # Do not write credential bytes before verifying the actual DACL.
            initial = _check_file(kernel, handle, stage, volume, sid, expected_size=0)
            check_parent()
            kernel.WriteFile.argtypes = [
                wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
            ]
            kernel.WriteFile.restype = wintypes.BOOL
            kernel.FlushFileBuffers.argtypes = [wintypes.HANDLE]
            kernel.FlushFileBuffers.restype = wintypes.BOOL
            written = wintypes.DWORD()
            buffer = ctypes.create_string_buffer(data)
            try:
                if not kernel.WriteFile(handle, buffer, len(data), ctypes.byref(written), None):
                    raise ctypes.WinError(ctypes.get_last_error())
                if written.value != len(data) or not kernel.FlushFileBuffers(handle):
                    raise OSError("credential write or flush incomplete")
            finally:
                ctypes.memset(buffer, 0, ctypes.sizeof(buffer))
            current = _check_file(kernel, handle, stage, volume, sid, expected_size=len(data))
            if current.index != initial.index:
                raise PermissionError("credential staging identity changed")
            check_parent()
            _publish(kernel, handle, target)
            published = True
            final = _check_file(kernel, handle, target, volume, sid, expected_size=len(data))
            check_parent()
            if final.index != initial.index:
                raise PermissionError("credential publication identity changed")
        finally:
            try:
                if not published:
                    # Only remove the exclusively owned staging handle.
                    flag = ctypes.c_ubyte(1)
                    if not _set_info(kernel)(handle, 4, ctypes.byref(flag), ctypes.sizeof(flag)):
                        raise OSError("credential staging cleanup requires local review")
            finally:
                if not kernel.CloseHandle(handle):
                    raise ctypes.WinError(ctypes.get_last_error())


def read_windows_token(path: Path) -> str:
    with _private_parent(path) as (kernel, target, volume, sid, check_parent):
        with _open_handle(kernel, target, directory=False, read_security=True) as handle:
            before = _check_file(kernel, handle, target, volume, sid)
            if not 0 < before.size <= 513:
                raise ValueError("invalid stored credential size")
            data = _read_prefix(kernel, handle, 514)
            after = _check_file(kernel, handle, target, volume, sid)
            check_parent()
            if before != after or len(data) != before.size:
                raise PermissionError("credential changed during read")
    try:
        token = data.decode("ascii").removesuffix("\n")
        if encode_token(token) != data:
            raise ValueError
    except (UnicodeError, ValueError):
        raise ValueError("invalid stored credential") from None
    return token


def create_private_directory(path: Path, *, inheritable: bool = False) -> None:
    """Create one new directory with a protected DACL; never edit existing ACLs."""
    with _private_parent(path) as (kernel, target, volume, sid, check_parent):
        check_parent()
        create = kernel.CreateDirectoryW
        create.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]
        create.restype = wintypes.BOOL
        with _private_security(sid, inheritable=inheritable) as attributes:
            if not create(str(target), ctypes.byref(attributes)):
                raise ctypes.WinError(ctypes.get_last_error())
        # Failure after creation is uncertain. Do not remove a directory by name.
        with _open_handle(kernel, target, directory=True, read_security=True) as handle:
            info = _identity(kernel, handle)
            if (
                not info.attributes & stat.FILE_ATTRIBUTE_DIRECTORY or info.volume != volume
                or _final_path(kernel, handle).parts != target.parts
            ):
                raise PermissionError("new private directory requires local review")
            verify = require_private_inheritable_sddl if inheritable else require_private_sddl
            verify(security_descriptor_sddl(handle), sid)
            check_parent()


def require_new_token_destination(path: Path) -> None:
    with _private_parent(path) as (_, target, _, _, check_parent):
        check_parent()
        try:
            target.lstat()
        except FileNotFoundError:
            return
        raise FileExistsError("credential destination already exists")
