"""Fail-closed security metadata preflight for local replacement prototypes."""
from __future__ import annotations

import ctypes
import os
import struct
from ctypes import wintypes

_STREAM_HEADER = struct.Struct("<IIqq")
_MAX_STREAM_INFO = 65536
_SECURITY_INFORMATION = 7  # OWNER | GROUP | DACL; not SACL.


def security_descriptor_sddl(handle: int) -> str:
    """Return owner/group/DACL SDDL for exact comparison, not an ACL clone."""
    if os.name != "nt":
        raise OSError("Windows security metadata unavailable")
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    free = kernel.LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    get = api.GetSecurityInfo
    get.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.DWORD,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    get.restype = wintypes.DWORD
    convert = api.ConvertSecurityDescriptorToStringSecurityDescriptorW
    convert.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD),
    ]
    convert.restype = wintypes.BOOL
    descriptor = ctypes.c_void_p()
    result = get(handle, 1, _SECURITY_INFORMATION, None, None, None, None,
                 ctypes.byref(descriptor))
    if result:
        raise ctypes.WinError(result)
    try:
        value = ctypes.c_void_p()
        if not convert(descriptor, 1, _SECURITY_INFORMATION, ctypes.byref(value), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.wstring_at(value)
        finally:
            free(value)
    finally:
        free(descriptor)


def parse_stream_names(buffer: bytes) -> tuple[str, ...]:
    names = []
    offset = 0
    while offset + _STREAM_HEADER.size <= len(buffer):
        next_offset, length, size, allocation = _STREAM_HEADER.unpack_from(buffer, offset)
        start = offset + _STREAM_HEADER.size
        end = start + length
        if not length or length % 2 or end > len(buffer) or size < 0 or allocation < 0:
            raise ValueError("invalid Windows stream record")
        if next_offset and (
            next_offset % 8 or next_offset < _STREAM_HEADER.size + length
            or offset + next_offset + _STREAM_HEADER.size > len(buffer)
        ):
            raise ValueError("invalid Windows stream offset")
        names.append(buffer[start:end].decode("utf-16-le"))
        if not next_offset:
            return tuple(names)
        offset += next_offset
    raise ValueError("incomplete Windows stream records")


def require_default_stream_only(kernel, handle: int) -> None:
    query = kernel.GetFileInformationByHandleEx
    query.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    query.restype = wintypes.BOOL
    buffer = ctypes.create_string_buffer(_MAX_STREAM_INFO)
    if not query(handle, 7, buffer, len(buffer)):  # FileStreamInfo
        raise ctypes.WinError(ctypes.get_last_error())
    if parse_stream_names(buffer.raw) != ("::$DATA",):
        raise PermissionError("replacement of files with additional streams is unsupported")


def require_matching_security(original_sddl: str, stage_handle: int) -> None:
    if security_descriptor_sddl(stage_handle) != original_sddl:
        raise PermissionError("staging owner/group/DACL differs from original")
