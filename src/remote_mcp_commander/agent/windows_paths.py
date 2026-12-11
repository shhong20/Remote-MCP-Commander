"""Conservative Windows local path validation, independent of remote file dispatch."""
from __future__ import annotations

import ctypes
import os
import re
import stat
from ctypes import wintypes
from pathlib import Path, PureWindowsPath

_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
_RESERVED = re.compile(r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])$")
_FORBIDDEN = frozenset('<>:"|?*')


def parse_local_windows_path(raw: str) -> PureWindowsPath:
    """Accept explicit local drive paths only; reject ambiguous Win32 spellings."""
    if not isinstance(raw, str) or len(raw) > 4096 or not _DRIVE.match(raw):
        raise ValueError("a local absolute Windows drive path is required")
    if any(ord(char) < 32 for char in raw):
        raise ValueError("control characters are not permitted in Windows paths")
    tail = raw[3:].replace("/", "\\")
    for component in tail.split("\\") if tail else ():
        if (
            not component or component.endswith((".", " "))
            or any(char in _FORBIDDEN for char in component)
            or _RESERVED.fullmatch(component.split(".", 1)[0].rstrip(" ").upper())
        ):
            raise ValueError("ambiguous or reserved Windows path component")
    return PureWindowsPath(raw)


def _require_fixed_drive(path: Path) -> None:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    drive_type = kernel.GetDriveTypeW
    drive_type.argtypes = [wintypes.LPCWSTR]
    drive_type.restype = wintypes.UINT
    if drive_type(path.anchor) != 3:
        raise PermissionError("only local fixed drives are supported")


def resolve_existing_windows_path(raw: str) -> Path:
    """Inspect an existing path and every ancestor; do not follow reparse points.

    This is a path preflight, not a race-free file handle or security sandbox.
    Callers must not use it as sole authorization for remote filesystem writes.
    """
    lexical = parse_local_windows_path(raw)
    if os.name != "nt":
        raise OSError("Windows native path validation is unavailable")
    path = Path(lexical)
    _require_fixed_drive(path)
    for component in reversed((path, *path.parents)):
        info = component.lstat()
        if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise PermissionError("Windows reparse points are not supported")
    resolved = path.resolve(strict=True)
    # Deny short-name aliases or other canonicalization that changes components.
    if resolved != path:
        raise PermissionError("Windows path canonicalization changed the path")
    return resolved


def resolve_windows_workspace(raw: str, roots: list[Path]) -> Path:
    """Preflight an existing directory beneath an explicitly configured root."""
    candidate = resolve_existing_windows_path(raw)
    if not candidate.is_dir():
        raise PermissionError("workspace must be a directory")
    for root in roots:
        canonical_root = resolve_existing_windows_path(str(root))
        if not canonical_root.is_dir() or canonical_root == canonical_root.parent:
            raise PermissionError("workspace root must be a non-volume directory")
        # Compare actual canonical components exactly, not casefolded Path
        # equality: Windows can enable case sensitivity on individual folders.
        root_parts = canonical_root.parts
        if candidate.parts[:len(root_parts)] == root_parts:
            return candidate
    raise PermissionError("workspace is outside configured roots")
