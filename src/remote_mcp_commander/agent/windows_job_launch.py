"""Creation-time Job association primitive; no remote dispatch yet."""
from __future__ import annotations

import ctypes
import os
import subprocess
from ctypes import wintypes
from pathlib import Path

from remote_mcp_commander.agent.native_commands import windows_launch_context
from remote_mcp_commander.agent.windows_job import WindowsJob

_JOB_LIST = 0x0002000D
_HANDLE_LIST = 0x00020002
_PSEUDOCONSOLE = 0x00020016
_STARTF_USESTDHANDLES = 0x00000100
_EXTENDED_STARTUPINFO_PRESENT = 0x00080000
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_CREATE_NO_WINDOW = 0x08000000
_WAIT_TIMEOUT = 258
_ERROR_INSUFFICIENT_BUFFER = 122


class _StartupInfo(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        *[(name, wintypes.DWORD) for name in (
            "dwX", "dwY", "dwXSize", "dwYSize", "dwXCountChars",
            "dwYCountChars", "dwFillAttribute", "dwFlags",
        )],
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _StartupInfoEx(ctypes.Structure):
    _fields_ = [
        ("StartupInfo", _StartupInfo),
        ("lpAttributeList", ctypes.c_void_p),
    ]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


def _kernel32():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    signatures = {
        "InitializeProcThreadAttributeList": (
            [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
             ctypes.POINTER(ctypes.c_size_t)], wintypes.BOOL,
        ),
        "UpdateProcThreadAttribute": (
            [ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t, ctypes.c_void_p,
             ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p], wintypes.BOOL,
        ),
        "DeleteProcThreadAttributeList": ([ctypes.c_void_p], None),
        "CreateProcessW": (
            [wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
             wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
             ctypes.POINTER(_StartupInfoEx), ctypes.POINTER(_ProcessInformation)],
            wintypes.BOOL,
        ),
        "CloseHandle": ([wintypes.HANDLE], wintypes.BOOL),
        "WaitForSingleObject": ([wintypes.HANDLE, wintypes.DWORD], wintypes.DWORD),
        "GetExitCodeProcess": (
            [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL,
        ),
        "IsProcessInJob": (
            [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)],
            wintypes.BOOL,
        ),
    }
    for name, (arguments, result) in signatures.items():
        function = getattr(kernel, name)
        function.argtypes = arguments
        function.restype = result
    return kernel


class CreatedJobProcess:
    """Own a process handle; the enclosing job owns process-tree lifetime."""

    def __init__(self, kernel, handle: int, pid: int) -> None:
        self._kernel = kernel
        self._handle: int | None = handle
        self.pid = pid

    @property
    def handle(self) -> int:
        if self._handle is None:
            raise RuntimeError("process handle is closed")
        return self._handle

    def in_job(self, job: WindowsJob) -> bool:
        result = wintypes.BOOL()
        if not self._kernel.IsProcessInJob(self.handle, job.handle, ctypes.byref(result)):
            raise ctypes.WinError(ctypes.get_last_error())
        return bool(result.value)

    def wait(self, timeout_ms: int) -> int | None:
        if not 0 <= timeout_ms <= 60_000:
            raise ValueError("wait timeout must be between 0 and 60000 ms")
        state = self._kernel.WaitForSingleObject(self.handle, timeout_ms)
        if state == _WAIT_TIMEOUT:
            return None
        if state != 0:
            raise ctypes.WinError(ctypes.get_last_error())
        code = wintypes.DWORD()
        if not self._kernel.GetExitCodeProcess(self.handle, ctypes.byref(code)):
            raise ctypes.WinError(ctypes.get_last_error())
        return code.value

    def close(self) -> None:
        if self._handle is not None:
            if not self._kernel.CloseHandle(self._handle):
                raise ctypes.WinError(ctypes.get_last_error())
            self._handle = None

    def __enter__(self) -> CreatedJobProcess:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def create_in_job(
    job: WindowsJob,
    executable: Path,
    args: list[str],
    *,
    _stdio_handles: tuple[int, int, int] | None = None,
    _pseudoconsole: int | None = None,
) -> CreatedJobProcess:
    """Internal primitive: caller must validate policy before invoking.

    Use only a verified absolute EXE and a minimal native environment. Only the
    internal pipe owner may supply an explicit standard-handle list.
    """
    if os.name != "nt":
        raise OSError("Windows Job process creation is unavailable")
    if _stdio_handles is not None and _pseudoconsole is not None:
        raise ValueError("standard handles and pseudoconsole are mutually exclusive")
    if _pseudoconsole is not None and not _pseudoconsole:
        raise ValueError("invalid pseudoconsole handle")
    if not executable.is_absolute():
        raise ValueError("an absolute executable path is required")
    executable = executable.resolve(strict=True)
    if executable.suffix.lower() != ".exe" or not executable.is_file():
        raise ValueError("a native EXE is required")
    if any("\x00" in arg for arg in args):
        raise ValueError("NUL in process argument")
    job_handle = job.handle
    kernel = _kernel32()
    cwd, env = windows_launch_context()
    command = subprocess.list2cmdline([str(executable), *args])
    if len(command.encode("utf-16-le")) // 2 >= 32767:
        raise ValueError("Windows command line is too long")
    command_buffer = ctypes.create_unicode_buffer(command)
    env_block = "\x00".join(f"{k}={v}" for k, v in sorted(env.items(), key=lambda x: x[0].upper()))
    env_buffer = ctypes.create_unicode_buffer(env_block + "\x00")
    attribute_count = 2 if (_stdio_handles is not None or _pseudoconsole is not None) else 1
    size = ctypes.c_size_t()
    if kernel.InitializeProcThreadAttributeList(None, attribute_count, 0, ctypes.byref(size)):
        raise OSError("unexpected attribute list sizing result")
    if ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER or not size.value:
        raise ctypes.WinError(ctypes.get_last_error())
    buffer = ctypes.create_string_buffer(size.value)
    attributes = ctypes.cast(buffer, ctypes.c_void_p)
    if not kernel.InitializeProcThreadAttributeList(
        attributes, attribute_count, 0, ctypes.byref(size)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        handles = (wintypes.HANDLE * 1)(job_handle)
        if not kernel.UpdateProcThreadAttribute(
            attributes, 0, _JOB_LIST, ctypes.byref(handles),
            ctypes.sizeof(handles), None, None,
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        startup = _StartupInfoEx()
        startup.StartupInfo.cb = ctypes.sizeof(startup)
        startup.lpAttributeList = attributes
        if _stdio_handles is not None:
            stdio = (wintypes.HANDLE * 3)(*_stdio_handles)
            if not kernel.UpdateProcThreadAttribute(
                attributes, 0, _HANDLE_LIST, ctypes.byref(stdio),
                ctypes.sizeof(stdio), None, None,
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            startup.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
            (
                startup.StartupInfo.hStdInput,
                startup.StartupInfo.hStdOutput,
                startup.StartupInfo.hStdError,
            ) = _stdio_handles
        if _pseudoconsole is not None:
            # Explicit NULL standard handles prevent a redirected parent stream
            # from leaking into the new console session. No handle inheritance.
            startup.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
            startup.StartupInfo.hStdInput = None
            startup.StartupInfo.hStdOutput = None
            startup.StartupInfo.hStdError = None
            # This attribute takes the HPCON value itself, not a pointer to a HANDLE.
            if not kernel.UpdateProcThreadAttribute(
                attributes, 0, _PSEUDOCONSOLE, ctypes.c_void_p(_pseudoconsole),
                ctypes.sizeof(wintypes.HANDLE), None, None,
            ):
                raise ctypes.WinError(ctypes.get_last_error())
        process = _ProcessInformation()
        flags = _EXTENDED_STARTUPINFO_PRESENT | _CREATE_UNICODE_ENVIRONMENT
        if _pseudoconsole is None:
            flags |= _CREATE_NO_WINDOW
        if not kernel.CreateProcessW(
            str(executable), command_buffer, None, None, _stdio_handles is not None, flags,
            ctypes.cast(env_buffer, ctypes.c_void_p), str(cwd),
            ctypes.byref(startup), ctypes.byref(process),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        if not kernel.CloseHandle(process.hThread):
            error = ctypes.get_last_error()
            kernel.CloseHandle(process.hProcess)
            job.close()
            raise ctypes.WinError(error)
        return CreatedJobProcess(kernel, process.hProcess, process.dwProcessId)
    finally:
        kernel.DeleteProcThreadAttributeList(attributes)
