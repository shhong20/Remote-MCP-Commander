"""Windows SCM mutation primitive behind the trusted Agent policy boundary.

The caller must be a trusted local policy boundary. The approved flag is
not an approval token or a substitute for gateway ticket consumption.
"""
from __future__ import annotations

import ctypes
import math
import time
from collections.abc import Collection
from contextlib import contextmanager
from ctypes import wintypes
from dataclasses import dataclass
from threading import Lock

from . import windows_scm as scm

_LOCK = Lock()
_START = 0x0010
_STOP = 0x0020
_ENUM_DEPENDENTS = 0x0008
_OWN_PROCESS = 0x0010
_ACCEPT_STOP = 0x0001
_STOPPED, _START_PENDING, _STOP_PENDING, _RUNNING = 1, 2, 3, 4


class ControlRejected(ValueError):
    """A precondition failed before this operation dispatched a mutation."""


@dataclass(frozen=True)
class ControlResult:
    action: str
    initial_state: str
    final_state: str
    outcome: str
    dispatched: bool


class _ServiceStatus(ctypes.Structure):
    _fields_ = scm._ServiceStatusProcess._fields_[:7]


class _NativeService:
    def __init__(self, api, handle):
        self.api, self.handle = api, handle

    def status(self):
        status = scm._ServiceStatusProcess()
        needed = wintypes.DWORD()
        if not self.api.QueryServiceStatusEx(
            self.handle, 0, ctypes.byref(status), ctypes.sizeof(status),
            ctypes.byref(needed),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        return status

    def assert_start_safe(self):
        buffer = ctypes.create_string_buffer(scm._CONFIG_BUFFER_BYTES)
        needed = wintypes.DWORD()
        if not self.api.QueryServiceConfigW(
            self.handle, buffer, ctypes.sizeof(buffer), ctypes.byref(needed),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        config = scm._QueryServiceConfig.from_buffer(buffer)
        if config.dwServiceType != _OWN_PROCESS or config.dwStartType not in {2, 3}:
            raise ControlRejected("unsupported service configuration")
        # Starting a service can implicitly start dependencies. Until a
        # dependency-aware approval protocol exists, refuse such operations.
        if scm._config_strings(buffer, config.lpDependencies, multi=True):
            raise ControlRejected("service has configured dependencies")

    def assert_stop_safe(self):
        needed, returned = wintypes.DWORD(), wintypes.DWORD()
        ok = self.api.EnumDependentServicesW(
            self.handle, 1, None, 0, ctypes.byref(needed), ctypes.byref(returned),
        )
        if not ok:
            error = ctypes.get_last_error()
            if error == scm._ERROR_MORE_DATA:
                raise ControlRejected("active dependent services")
            raise ctypes.WinError(error)
        if needed.value or returned.value:
            raise ControlRejected("active dependent services")

    def start(self):
        if not self.api.StartServiceW(self.handle, 0, None):
            raise ctypes.WinError(ctypes.get_last_error())

    def stop(self):
        status = _ServiceStatus()
        if not self.api.ControlService(self.handle, 1, ctypes.byref(status)):
            raise ctypes.WinError(ctypes.get_last_error())


@contextmanager
def _open(name, action):
    api = scm._api()
    api.StartServiceW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.LPCWSTR),
    ]
    api.StartServiceW.restype = wintypes.BOOL
    api.ControlService.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(_ServiceStatus),
    ]
    api.ControlService.restype = wintypes.BOOL
    api.EnumDependentServicesW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
    ]
    api.EnumDependentServicesW.restype = wintypes.BOOL
    access = scm._SERVICE_QUERY_STATUS
    if action in {"start", "restart"}:
        access |= scm._SERVICE_QUERY_CONFIG | _START
    if action in {"stop", "restart"}:
        access |= _ENUM_DEPENDENTS | _STOP
    with scm._scm(api, scm._SC_MANAGER_CONNECT) as manager:
        handle = api.OpenServiceW(manager, name, access)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            yield _NativeService(api, handle)
        finally:
            if not api.CloseServiceHandle(handle):
                raise ctypes.WinError(ctypes.get_last_error())


def _state(status):
    return scm._STATES.get(status.dwCurrentState, "unknown")


def _check(status, expected, *, stopping=False):
    if status.dwServiceType != _OWN_PROCESS:
        raise ControlRejected("only standalone Win32 services supported")
    if status.dwCurrentState != expected:
        raise ControlRejected("service state changed or is not stable")
    if stopping and not status.dwControlsAccepted & _ACCEPT_STOP:
        raise ControlRejected("service does not accept stop")


def _wait(service, desired, pending, deadline):
    while time.monotonic() < deadline:
        status = service.status()
        if status.dwServiceType != _OWN_PROCESS:
            return "unknown"
        if time.monotonic() >= deadline:
            return "unknown"
        if status.dwCurrentState == desired:
            return _state(status)
        if status.dwCurrentState != pending:
            return _state(status)
        time.sleep(min(0.1, max(0, deadline - time.monotonic())))
    return "unknown"


def _run(service, action, expected_state, deadline):
    if time.monotonic() >= deadline:
        raise ControlRejected("deadline expired before status query")
    initial = service.status()
    expected = _STOPPED if expected_state == "stopped" else _RUNNING
    _check(initial, expected)
    before = _state(initial)
    if (action == "start" and expected == _RUNNING) or (
        action == "stop" and expected == _STOPPED
    ):
        return ControlResult(action, before, before, "no_change", False)
    if action == "restart" and expected != _RUNNING:
        raise ControlRejected("restart requires a running service")
    if action in {"start", "restart"}:
        service.assert_start_safe()
    if action in {"stop", "restart"}:
        service.assert_stop_safe()
    _check(service.status(), expected, stopping=action in {"stop", "restart"})
    if time.monotonic() >= deadline:
        raise ControlRejected("deadline expired before dispatch")
    # After a native call begins, failures cannot be treated as a clean
    # rejection. In particular, do not automatically retry or compensate.
    final = "unknown"
    try:
        if action in {"stop", "restart"}:
            service.stop()
            final = _wait(service, _STOPPED, _STOP_PENDING, deadline)
            if final != "stopped":
                return ControlResult(action, before, final, "uncertain", True)
        if action in {"start", "restart"}:
            service.assert_start_safe()
            _check(service.status(), _STOPPED)
            if time.monotonic() >= deadline:
                return ControlResult(action, before, final, "incomplete", action == "restart")
            service.start()
            final = _wait(service, _RUNNING, _START_PENDING, deadline)
            if final != "running":
                return ControlResult(action, before, final, "uncertain", True)
    except (OSError, ValueError):
        # A restart may already have stopped the service. Report the
        # uncertainty without another mutation or leaking raw native errors.
        return ControlResult(action, before, "unknown", "uncertain", True)
    return ControlResult(action, before, final, "completed", True)


def control_service(
    name: str, action: str, *, expected_state: str, approved: bool = False,
    allowed_services: Collection[str] = (), timeout: float = 15,
    deadline: float | None = None,
) -> ControlResult:
    """Trusted local entry; the caller enforces the shared SCM lock and approval."""
    scm.validate_service_name(name)
    if approved is not True or name.casefold() not in {
        item.casefold() for item in allowed_services
    }:
        raise ControlRejected("service control not authorized")
    if action not in {"start", "stop", "restart"}:
        raise ControlRejected("unsupported service action")
    if expected_state not in {"running", "stopped"}:
        raise ControlRejected("invalid expected state")
    if not math.isfinite(timeout) or not 0.1 <= timeout <= 30:
        raise ControlRejected("invalid service control timeout")
    if deadline is not None and not math.isfinite(deadline):
        raise ControlRejected("invalid service control deadline")
    local_deadline = time.monotonic() + timeout
    if deadline is not None:
        local_deadline = min(local_deadline, deadline)
    if time.monotonic() >= local_deadline:
        raise ControlRejected("deadline expired before open")
    if not _LOCK.acquire(blocking=False):
        raise ControlRejected("service control already active")
    try:
        with _open(name, action) as service:
            return _run(service, action, expected_state, local_deadline)
    finally:
        _LOCK.release()
