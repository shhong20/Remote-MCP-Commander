"""Read-only local Windows Service Control Manager inspection.

Only local SCM and query/enumeration rights are requested. No service
configuration, accounts, executable paths, registry access or actions.
"""
from __future__ import annotations

import ctypes
import os
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import wintypes
from dataclasses import dataclass

_SC_MANAGER_CONNECT = 0x0001
_SC_MANAGER_ENUMERATE_SERVICE = 0x0004
_SERVICE_QUERY_STATUS = 0x0004
_SERVICE_WIN32 = 0x0030
_SERVICE_STATE_ALL = 0x0003
_ERROR_MORE_DATA = 234
_ENUM_BUFFER_BYTES = 256 * 1024

_STATES = {
    1: "stopped", 2: "start_pending", 3: "stop_pending", 4: "running",
    5: "continue_pending", 6: "pause_pending", 7: "paused",
}


class _ServiceStatusProcess(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint32) for name in (
        "dwServiceType", "dwCurrentState", "dwControlsAccepted", "dwWin32ExitCode",
        "dwServiceSpecificExitCode", "dwCheckPoint", "dwWaitHint", "dwProcessId",
        "dwServiceFlags",
    )]


class _EnumServiceStatusProcess(ctypes.Structure):
    _fields_ = [
        ("lpServiceName", wintypes.LPWSTR),
        ("lpDisplayName", wintypes.LPWSTR),
        ("ServiceStatusProcess", _ServiceStatusProcess),
    ]


@dataclass(frozen=True)
class ServiceObservation:
    name: str
    state: str
    pid: int | None
    service_type: int
    display_name: str | None = None


@dataclass(frozen=True)
class ServiceEnumeration:
    services: tuple[ServiceObservation, ...]
    truncated: bool


def validate_service_name(name: str) -> None:
    # Internal SCM service name, not a display label or a remote machine path.
    if (
        not 1 <= len(name) <= 256 or name != name.strip()
        or any(c in "/\\\x00" or ord(c) < 32 or ord(c) == 127 for c in name)
    ):
        raise ValueError("invalid Windows service name")


def _observe(
    name: str, status: _ServiceStatusProcess, display_name: str | None = None,
) -> ServiceObservation:
    # SCM reports a potentially invalid PID in start/stop-pending states.
    # A shared-process service may also share its PID with other services.
    pid = (
        int(status.dwProcessId)
        if status.dwCurrentState in {4, 5, 6, 7} and status.dwProcessId
        else None
    )
    return ServiceObservation(
        name, _STATES.get(status.dwCurrentState, "unknown"), pid,
        int(status.dwServiceType), display_name,
    )


def _api():
    if os.name != "nt":
        raise OSError("Windows SCM is unavailable on this platform")
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    api.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    api.OpenSCManagerW.restype = wintypes.HANDLE
    api.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    api.OpenServiceW.restype = wintypes.HANDLE
    api.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    api.CloseServiceHandle.restype = wintypes.BOOL
    api.QueryServiceStatusEx.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    api.QueryServiceStatusEx.restype = wintypes.BOOL
    api.EnumServicesStatusExW.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
        wintypes.LPCWSTR,
    ]
    api.EnumServicesStatusExW.restype = wintypes.BOOL
    return api


@contextmanager
def _scm(api, access: int) -> Iterator[int]:
    handle = api.OpenSCManagerW(None, None, access)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield handle
    finally:
        if not api.CloseServiceHandle(handle):
            raise ctypes.WinError(ctypes.get_last_error())


def query_service(name: str) -> ServiceObservation:
    validate_service_name(name)
    api = _api()
    with _scm(api, _SC_MANAGER_CONNECT) as scm:
        service = api.OpenServiceW(scm, name, _SERVICE_QUERY_STATUS)
        if not service:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            status = _ServiceStatusProcess()
            needed = wintypes.DWORD()
            if not api.QueryServiceStatusEx(
                service, 0, ctypes.byref(status), ctypes.sizeof(status), ctypes.byref(needed),
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            return _observe(name, status)
        finally:
            if not api.CloseServiceHandle(service):
                raise ctypes.WinError(ctypes.get_last_error())


def enumerate_services(*, limit: int = 100) -> ServiceEnumeration:
    """One bounded SCM page. Truncated is explicit; no claim of complete inventory."""
    if not 1 <= limit <= 500:
        raise ValueError("invalid Windows service list limit")
    api = _api()
    with _scm(api, _SC_MANAGER_ENUMERATE_SERVICE) as scm:
        buffer = ctypes.create_string_buffer(_ENUM_BUFFER_BYTES)
        needed, returned, resume = wintypes.DWORD(), wintypes.DWORD(), wintypes.DWORD()
        success = api.EnumServicesStatusExW(
            scm, 0, _SERVICE_WIN32, _SERVICE_STATE_ALL,
            buffer, ctypes.sizeof(buffer), ctypes.byref(needed), ctypes.byref(returned),
            ctypes.byref(resume), None,
        )
        if not success:
            error = ctypes.get_last_error()
            if error != _ERROR_MORE_DATA:
                raise ctypes.WinError(error)
        count = returned.value
        if count > ctypes.sizeof(buffer) // ctypes.sizeof(_EnumServiceStatusProcess):
            raise OSError("invalid native service count")
        entries = (_EnumServiceStatusProcess * count).from_buffer(buffer)
        observations = tuple(
            _observe(entry.lpServiceName, entry.ServiceStatusProcess, entry.lpDisplayName)
            for entry in entries[:limit]
        )
        return ServiceEnumeration(observations, not success or count > limit)
