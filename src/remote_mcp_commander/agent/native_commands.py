"""Restricted native Windows command profiles; never search PATH on Windows."""
from __future__ import annotations

import os
from pathlib import Path

WINDOWS_READ_ONLY_COMMANDS = frozenset({"hostname", "whoami"})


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
    if name not in WINDOWS_READ_ONLY_COMMANDS:
        return None
    try:
        directory = windows_directory(system=True).resolve(strict=True)
        candidate = directory / f"{name}.exe"
        resolved = candidate.resolve(strict=True)
        if resolved.parent != directory or not resolved.is_file():
            return None
        return str(resolved)
    except (OSError, RuntimeError, ValueError):
        return None


def validate_native_options(
    argv: list[str], *, cwd: str | None, env: dict[str, str] | None
) -> str | None:
    if not is_windows():
        return None
    if len(argv) != 1 or argv[0] not in WINDOWS_READ_ONLY_COMMANDS:
        return "Windows native execution currently supports only argument-free hostname and whoami"
    if cwd is not None or env:
        return "Windows native execution does not yet support custom cwd or environment"
    return None


def windows_launch_context() -> tuple[Path, dict[str, str]]:
    system = windows_directory(system=True)
    root = windows_directory(system=False)
    return system, {"SystemRoot": str(root), "WINDIR": str(root), "PATH": str(system)}
