"""Native platform facts shared by the Agent's existing tool implementations."""
from __future__ import annotations

import os
import platform
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Literal

PlatformFamily = Literal["linux", "windows", "macos", "other"]


@dataclass(frozen=True)
class PlatformAdapter:
    family: PlatformFamily
    posix: bool

    @property
    def supports_posix_pty(self) -> bool:
        return self.posix

    @property
    def supports_systemd(self) -> bool:
        return self.family == "linux" and self.posix

    def system_disk_root(self, *, system_root: str, home: str) -> str:
        if self.family != "windows":
            return "/"
        for value in (system_root, home):
            path = PureWindowsPath(value)
            if path.is_absolute() and path.anchor:
                return path.anchor
        raise ValueError("Windows system volume is unavailable")


def adapter_for(system: str, os_name: str) -> PlatformAdapter:
    family: PlatformFamily = "other"
    if system == "Windows" and os_name == "nt":
        family = "windows"
    elif system == "Darwin" and os_name == "posix":
        family = "macos"
    elif system == "Linux" and os_name == "posix":
        family = "linux"
    return PlatformAdapter(family=family, posix=os_name == "posix")


def native_adapter() -> PlatformAdapter:
    return adapter_for(platform.system(), os.name)


def native_system_disk_root() -> str:
    return native_adapter().system_disk_root(
        system_root=os.environ.get("SystemRoot", ""),
        home=str(Path.home()),
    )
