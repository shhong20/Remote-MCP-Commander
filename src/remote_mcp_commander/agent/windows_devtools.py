"""Operator-pinned, version-only Windows development tool profiles."""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import stat
from ctypes import wintypes
from pathlib import Path

VERSION_PROFILES = {
    "windows-python-version": ("python.exe", ("-I", "-S", "--version")),
    "windows-git-version": ("git.exe", ("--version",)),
    "windows-node-version": ("node.exe", ("--version",)),
    "windows-docker-version": ("docker.exe", ("--version",)),
}
_MAX_BINARY_BYTES = 256 * 1024 * 1024


def parse_registration(raw: str, name: str) -> tuple[str, str] | None:
    if name not in VERSION_PROFILES or len(raw) > 16384:
        return None
    try:
        registrations = json.loads(raw)
        if not isinstance(registrations, dict):
            return None
        entry = registrations.get(name)
        if not isinstance(entry, dict) or set(entry) != {"path", "sha256"}:
            return None
        path, digest = entry["path"], entry["sha256"]
        if not isinstance(path, str) or not isinstance(digest, str):
            return None
        if not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
            return None
        if not re.match(r"^[A-Za-z]:[\\/]", path) or "\x00" in path or ":" in path[2:]:
            return None
        segments = path[3:].replace("/", "\\").split("\\")
        if any(not segment or segment.endswith((".", " ")) for segment in segments):
            return None
        if segments[-1].lower() != VERSION_PROFILES[name][0]:
            return None
        return path, digest.lower()
    except (ValueError, TypeError, RecursionError):
        return None


def resolve_registered_tool(name: str, registry_json: str) -> str | None:
    """Check a local registration; never discover or search PATH for these tools.

    The operator must protect the installation and dependencies from modification.
    A digest check alone is not an atomic execution or DLL trust guarantee.
    """
    if os.name != "nt":
        return None
    entry = parse_registration(registry_json, name)
    if entry is None:
        return None
    raw_path, digest = entry
    try:
        path = Path(raw_path)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        drive_type = kernel.GetDriveTypeW
        drive_type.argtypes = [wintypes.LPCWSTR]
        drive_type.restype = wintypes.UINT
        if drive_type(path.anchor) != 3:  # DRIVE_FIXED
            return None
        # Reject symlinks, junctions and other reparse points along the whole path.
        for component in (path, *path.parents):
            info = component.lstat()
            if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                return None
        if path.resolve(strict=True) != path or not path.is_file():
            return None
        with path.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            if not 0 < size <= _MAX_BINARY_BYTES:
                return None
            hasher = hashlib.sha256()
            remaining = size
            while remaining:
                chunk = stream.read(min(1024 * 1024, remaining))
                if not chunk:
                    return None
                hasher.update(chunk)
                remaining -= len(chunk)
            if stream.read(1) or hasher.hexdigest() != digest:
                return None
        return str(path)
    except (OSError, RuntimeError, ValueError):
        return None
