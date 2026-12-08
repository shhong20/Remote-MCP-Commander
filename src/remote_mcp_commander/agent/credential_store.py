"""Local opt-in native credential dispatch; no legacy fallback."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from remote_mcp_commander.agent import native_credentials, windows_credentials


def _backend():
    if sys.platform == "win32" and os.name == "nt":
        return windows_credentials
    if sys.platform in {"linux", "darwin"} and os.name == "posix":
        return native_credentials
    raise OSError("native credential storage unavailable")


def create_private_directory(path: Path) -> None:
    _backend().create_private_directory(path)


def require_new_destination(path: Path) -> None:
    _backend().require_new_token_destination(path)


def create_token(path: Path, token: str) -> None:
    backend = _backend()
    if backend is windows_credentials:
        backend.create_windows_token(path, token)
    else:
        backend.create_posix_token(path, token)


def read_token(path: Path) -> str:
    backend = _backend()
    if backend is windows_credentials:
        return backend.read_windows_token(path)
    return backend.read_posix_token(path)
