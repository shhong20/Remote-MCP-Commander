"""Local, bounded filesystem inspection of declared Python profiles.

A snapshot is diagnostic evidence, not a launch authorization or an open
execution handle. It must not be used to bypass a later policy check.
"""
from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from typing import Literal

from remote_mcp_commander.agent.development_inventory import _dir, _root
from remote_mcp_commander.agent.development_profiles import DevelopmentExecutionProfile

MAX_ALIAS_HOPS = 8
PYTHON_BASENAME = re.compile(r"python(?:[0-9]{1,2}(?:\.[0-9]{1,2}){0,2})?")


@dataclass(frozen=True)
class PythonFileSnapshot:
    state: Literal["verified_metadata", "missing", "unsafe", "unavailable"]
    device: int | None = None
    inode: int | None = None
    size: int | None = None
    mtime_ns: int | None = None
    ctime_ns: int | None = None


def _trusted_metadata(info: os.stat_result) -> bool:
    return (
        info.st_uid in {0, os.geteuid()}
        and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    )


def inspect_profile_python(profile: DevelopmentExecutionProfile) -> PythonFileSnapshot:
    """Inspect bin/python and bounded same-directory aliases; do not execute."""
    if os.name != "posix" or not all(
        hasattr(os, name) for name in ("O_NOFOLLOW", "O_DIRECTORY")
    ):
        return PythonFileSnapshot("unavailable")
    try:
        with _root(profile.prefix) as root, _dir(root, "bin") as bin_fd:
            if not all(_trusted_metadata(os.fstat(fd)) for fd in (root, bin_fd)):
                return PythonFileSnapshot("unsafe")
            name = "python"
            visited: set[str] = set()
            for _ in range(MAX_ALIAS_HOPS + 1):
                if name in visited or PYTHON_BASENAME.fullmatch(name) is None:
                    return PythonFileSnapshot("unsafe")
                visited.add(name)
                info = os.stat(name, dir_fd=bin_fd, follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    if info.st_uid not in {0, os.geteuid()}:
                        return PythonFileSnapshot("unsafe")
                    name = os.readlink(name, dir_fd=bin_fd)
                    continue
                if not stat.S_ISREG(info.st_mode) or not _trusted_metadata(info):
                    return PythonFileSnapshot("unsafe")
                if not info.st_mode & stat.S_IXUSR or info.st_mode & (
                    stat.S_ISUID | stat.S_ISGID
                ):
                    return PythonFileSnapshot("unsafe")
                # O_PATH on Linux cannot open a substituted device or FIFO
                # for I/O. Elsewhere use metadata only, never a read handle.
                if hasattr(os, "O_PATH"):
                    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=bin_fd)
                    try:
                        actual = os.fstat(fd)
                    finally:
                        os.close(fd)
                else:
                    actual = os.stat(name, dir_fd=bin_fd, follow_symlinks=False)
                if not stat.S_ISREG(actual.st_mode) or actual != info:
                    return PythonFileSnapshot("unsafe")
                return PythonFileSnapshot(
                    "verified_metadata", actual.st_dev, actual.st_ino,
                    actual.st_size, actual.st_mtime_ns, actual.st_ctime_ns,
                )
            return PythonFileSnapshot("unsafe")
    except FileNotFoundError:
        return PythonFileSnapshot("missing")
    except OSError:
        return PythonFileSnapshot("unavailable")
