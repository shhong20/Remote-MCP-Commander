"""Restricted native Windows command profiles; never search PATH on Windows."""
from __future__ import annotations

import os
from pathlib import Path

from remote_mcp_commander.agent.windows_devtools import VERSION_PROFILES

WINDOWS_READ_ONLY_COMMANDS = frozenset({"hostname", "whoami"})
WINDOWS_POWERSHELL_PROFILE = "windows-powershell"
WINDOWS_STDIN_PROFILE = "windows-stdin-echo"
_WINDOWS_STDIN_SCRIPT = (
    "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
    "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
    "$buffer = New-Object char[] 1024; "
    "while (($n = [Console]::In.Read($buffer, 0, $buffer.Length)) -gt 0) "
    "{ [Console]::Out.Write($buffer, 0, $n); [Console]::Out.Flush() }"
)
_POWERSHELL_QUERIES = {
    "engine-version": "[Console]::WriteLine($PSVersionTable.PSVersion.ToString())",
    "os-bitness": "[Console]::WriteLine([System.Environment]::Is64BitOperatingSystem)",
}


def validate_powershell_profile(argv: list[str]) -> str | None:
    if len(argv) != 2 or argv[1] not in _POWERSHELL_QUERIES:
        return "windows-powershell requires a fixed query: engine-version or os-bitness"
    return None


def native_launch_args(argv: list[str]) -> list[str]:
    if argv[0] in VERSION_PROFILES:
        if len(argv) != 1:
            raise ValueError("Windows version profiles take no arguments")
        return list(VERSION_PROFILES[argv[0]][1])
    if argv[0] == WINDOWS_STDIN_PROFILE:
        if len(argv) != 1:
            raise ValueError("windows-stdin-echo takes no arguments")
        return ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_STDIN_SCRIPT]
    if argv[0] != WINDOWS_POWERSHELL_PROFILE:
        return argv[1:]
    error = validate_powershell_profile(argv)
    if error:
        raise ValueError(error)
    return [
        "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
        _POWERSHELL_QUERIES[argv[1]],
    ]


def is_windows() -> bool:
    return os.name == "nt"


def windows_directory(*, system: bool) -> Path:
    if not is_windows():
        raise OSError("Windows directory API is unavailable")
    import ctypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    query = kernel.GetSystemDirectoryW if system else kernel.GetWindowsDirectoryW
    query.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
    query.restype = ctypes.c_uint
    buffer = ctypes.create_unicode_buffer(32768)
    size = query(buffer, len(buffer))
    if not 0 < size < len(buffer):
        raise OSError("Windows directory lookup failed")
    result = Path(buffer.value)
    if not result.is_absolute() or not result.is_dir():
        raise OSError("Windows directory is unavailable")
    return result


def resolve_windows_command(name: str) -> str | None:
    if name not in WINDOWS_READ_ONLY_COMMANDS and name not in {
        WINDOWS_POWERSHELL_PROFILE, WINDOWS_STDIN_PROFILE,
    }:
        return None
    try:
        directory = windows_directory(system=True).resolve(strict=True)
        if name in {WINDOWS_POWERSHELL_PROFILE, WINDOWS_STDIN_PROFILE}:
            candidate = directory / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        else:
            candidate = directory / f"{name}.exe"
        resolved = candidate.resolve(strict=True)
        if resolved != candidate or not resolved.is_file():
            return None
        return str(resolved)
    except (OSError, RuntimeError, ValueError):
        return None


def validate_native_options(
    argv: list[str], *, cwd: str | None, env: dict[str, str] | None
) -> str | None:
    if not is_windows():
        return None
    if argv and argv[0] in VERSION_PROFILES:
        if len(argv) != 1:
            return "Windows version profiles take no arguments"
    elif argv and argv[0] == WINDOWS_STDIN_PROFILE:
        if len(argv) != 1:
            return "windows-stdin-echo takes no arguments"
    elif argv and argv[0] == WINDOWS_POWERSHELL_PROFILE:
        error = validate_powershell_profile(argv)
        if error:
            return error
    elif len(argv) != 1 or argv[0] not in WINDOWS_READ_ONLY_COMMANDS:
        return "Windows native execution requires a supported read-only profile"
    if cwd is not None or env:
        return "Windows native execution does not yet support custom cwd or environment"
    return None


def windows_launch_context() -> tuple[Path, dict[str, str]]:
    system = windows_directory(system=True)
    root = windows_directory(system=False)
    return system, {"SystemRoot": str(root), "WINDIR": str(root), "PATH": str(system)}
