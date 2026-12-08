"""Conservative Windows credential ACL inspection; no token content is read."""
from __future__ import annotations

import ctypes
import os
import re
import stat
from ctypes import wintypes
from pathlib import Path

from remote_mcp_commander.agent.windows_file_handles import (
    _final_path,
    _identity,
    _kernel32,
    _open_handle,
)
from remote_mcp_commander.agent.windows_paths import resolve_existing_windows_path
from remote_mcp_commander.agent.windows_security_metadata import security_descriptor_sddl

_SID = re.compile(r"S-1-[0-9]+(?:-[0-9]+)+")
_ACE = re.compile(r"\(A;;(?:FA|0x1f01ff);;;([^();]+)\)")


def require_private_sddl(sddl: str, user_sid: str) -> None:
    """Accept only the narrow canonical protected owner/full-access DACL.

    SYSTEM and built-in Administrators may have full access; reject inherited,
    unknown, conditional, deny, null or noncanonical ACLs instead of inferring
    effective access from arbitrary SDDL. This is deliberately restrictive.
    """
    if _SID.fullmatch(user_sid) is None:
        raise ValueError("invalid current user identity")
    match = re.fullmatch(r"O:([^:]+)G:([^:]+)D:P(?:AI|AR)?((?:\([^()]*\))+)", sddl)
    if match is None or match[1] != user_sid:
        raise PermissionError("credential owner or protected DACL rejected")
    aces = match[3]
    entries = list(_ACE.finditer(aces))
    if "".join(item[0] for item in entries) != aces:
        raise PermissionError("credential ACE format rejected")
    trustees = [item[1] for item in entries]
    allowed = {user_sid, "SY", "BA", "S-1-5-18", "S-1-5-32-544"}
    if user_sid not in trustees or any(item not in allowed for item in trustees):
        raise PermissionError("credential DACL trustees rejected")


def current_user_sid() -> str:
    if os.name != "nt":
        raise OSError("Windows credential ACL inspection unavailable")
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.argtypes = []
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    advapi.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi.GetTokenInformation.restype = wintypes.BOOL
    advapi.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    token = wintypes.HANDLE()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        length = wintypes.DWORD()
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(length))
        if not ctypes.sizeof(ctypes.c_void_p) <= length.value <= 65536:
            raise OSError("current user token information unavailable")
        buffer = ctypes.create_string_buffer(length.value)
        if not advapi.GetTokenInformation(token, 1, buffer, length, ctypes.byref(length)):
            raise ctypes.WinError(ctypes.get_last_error())
        # TOKEN_USER begins with SID_AND_ATTRIBUTES.Sid.
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
        text = ctypes.c_void_p()
        if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            value = ctypes.wstring_at(text)
            if _SID.fullmatch(value) is None:
                raise OSError("current user SID unavailable")
            return value
        finally:
            kernel.LocalFree(text)
    finally:
        kernel.CloseHandle(token)


def inspect_windows_token_acl(path: Path) -> None:
    """Validate existing file metadata and ACL on a single checked handle."""
    user_sid = current_user_sid()
    candidate = resolve_existing_windows_path(str(path))
    kernel = _kernel32()
    with _open_handle(kernel, candidate, directory=False, read_security=True) as handle:
        info = _identity(kernel, handle)
        if (
            info.attributes & stat.FILE_ATTRIBUTE_DIRECTORY or info.links != 1
            or _final_path(kernel, handle).parts != candidate.parts
        ):
            raise PermissionError("credential file handle rejected")
        require_private_sddl(security_descriptor_sddl(handle), user_sid)
