"""Local, bounded filesystem inspection of declared Python profiles.

A snapshot is diagnostic evidence, not a launch authorization or an open
execution handle. It must not be used to bypass a later policy check.
"""
from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from itertools import islice
from typing import Literal

from remote_mcp_commander.agent.development_inventory import (
    MAX_METADATA_ENTRIES,
    PYTEST_DIST,
    _dir,
    _root,
)
from remote_mcp_commander.agent.development_profiles import DevelopmentExecutionProfile

MAX_ALIAS_HOPS = 8
PYTHON_BASENAME = re.compile(r"python(?:[0-9]{1,2}(?:\.[0-9]{1,2}){0,2})?")


@dataclass(frozen=True)
class FileIdentity:
    device: int
    inode: int
    mode: int
    uid: int
    gid: int
    size: int
    mtime_ns: int
    ctime_ns: int

    @classmethod
    def from_stat(cls, info: os.stat_result) -> FileIdentity:
        return cls(
            info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns,
        )


@dataclass(frozen=True)
class PythonFileSnapshot:
    state: Literal["verified_metadata", "missing", "unsafe", "unavailable"]
    device: int | None = None
    inode: int | None = None
    size: int | None = None
    mtime_ns: int | None = None
    ctime_ns: int | None = None
    python_minor: str | None = None
    directories: tuple[FileIdentity, ...] = ()
    aliases: tuple[tuple[str, FileIdentity, str], ...] = ()
    target: FileIdentity | None = None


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
            result = _inspect_python_at(root, bin_fd)
        if result.state != "verified_metadata":
            return result
        with _root(profile.prefix) as root, _dir(root, "bin") as bin_fd:
            if _inspect_python_at(root, bin_fd) != result:
                return PythonFileSnapshot("unsafe")
        return result
    except FileNotFoundError:
        return PythonFileSnapshot("missing")
    except OSError:
        return PythonFileSnapshot("unavailable")


def _minor_from_basename(name: str) -> str | None:
    match = re.fullmatch(r'python([0-9]{1,2}\.[0-9]{1,2})(?:\.[0-9]{1,2})?', name)
    return match.group(1) if match else None


def _inspect_python_at(root: int, bin_fd: int) -> PythonFileSnapshot:
    directory_stats = tuple(os.fstat(fd) for fd in (root, bin_fd))
    if not all(_trusted_metadata(info) for info in directory_stats):
        return PythonFileSnapshot("unsafe")
    directories = tuple(FileIdentity.from_stat(info) for info in directory_stats)
    aliases: list[tuple[str, FileIdentity, str]] = []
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
            target = os.readlink(name, dir_fd=bin_fd)
            identity = FileIdentity.from_stat(info)
            if FileIdentity.from_stat(os.stat(
                name, dir_fd=bin_fd, follow_symlinks=False,
            )) != identity:
                return PythonFileSnapshot("unsafe")
            aliases.append((name, identity, target))
            name = target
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
        if not stat.S_ISREG(actual.st_mode) or (
            FileIdentity.from_stat(actual) != FileIdentity.from_stat(info)
        ):
            return PythonFileSnapshot("unsafe")
        return PythonFileSnapshot(
            "verified_metadata", actual.st_dev, actual.st_ino,
            actual.st_size, actual.st_mtime_ns, actual.st_ctime_ns,
            python_minor=_minor_from_basename(name),
            directories=directories, aliases=tuple(aliases),
            target=FileIdentity.from_stat(actual),
        )
    return PythonFileSnapshot("unsafe")


@dataclass(frozen=True)
class PytestMetadataSnapshot:
    state: Literal[
        "matched_metadata", "not_registered", "python_unverified",
        "python_version_unknown", "missing", "ambiguous", "unsafe", "partial",
    ]
    python: PythonFileSnapshot | None = None
    versions: tuple[str, ...] = ()


def _pytest_at(root: int, python: PythonFileSnapshot) -> PytestMetadataSnapshot:
    if python.state != "verified_metadata":
        return PytestMetadataSnapshot("python_unverified", python)
    if python.python_minor is None:
        return PytestMetadataSnapshot("python_version_unknown", python)
    try:
        with (
            _dir(root, "lib") as lib,
            _dir(lib, "python" + python.python_minor) as pylib,
            _dir(pylib, "site-packages") as site,
        ):
            if not all(_trusted_metadata(os.fstat(fd)) for fd in (lib, pylib, site)):
                return PytestMetadataSnapshot("unsafe", python)
            versions = set()
            with os.scandir(site) as entries:
                for i, entry in enumerate(islice(entries, MAX_METADATA_ENTRIES + 1)):
                    if i == MAX_METADATA_ENTRIES:
                        return PytestMetadataSnapshot("partial", python)
                    match = PYTEST_DIST.fullmatch(entry.name)
                    if not match:
                        continue
                    info = entry.stat(follow_symlinks=False)
                    if not stat.S_ISDIR(info.st_mode) or not _trusted_metadata(info):
                        return PytestMetadataSnapshot("unsafe", python)
                    versions.add(match.group(1))
                    if len(versions) > 1:
                        return PytestMetadataSnapshot("ambiguous", python)
            if not versions:
                return PytestMetadataSnapshot("missing", python)
            with _dir(site, "pytest") as pkg:
                info = os.stat("__init__.py", dir_fd=pkg, follow_symlinks=False)
                if not (
                    _trusted_metadata(os.fstat(pkg)) and stat.S_ISREG(info.st_mode)
                    and _trusted_metadata(info)
                ):
                    return PytestMetadataSnapshot("unsafe", python)
            return PytestMetadataSnapshot("matched_metadata", python, tuple(sorted(versions)))
    except FileNotFoundError:
        return PytestMetadataSnapshot("missing", python)
    except OSError:
        return PytestMetadataSnapshot("unsafe", python)


def inspect_profile_pytest(profile: DevelopmentExecutionProfile) -> PytestMetadataSnapshot:
    """Associate metadata with a versioned interpreter basename, without importing it."""
    if "pytest" not in profile.tools:
        return PytestMetadataSnapshot("not_registered")
    if os.name != "posix" or not all(
        hasattr(os, name) for name in ("O_NOFOLLOW", "O_DIRECTORY")
    ):
        return PytestMetadataSnapshot("python_unverified")
    try:
        with _root(profile.prefix) as root, _dir(root, "bin") as bin_fd:
            python = _inspect_python_at(root, bin_fd)
            result = _pytest_at(root, python)
            if _inspect_python_at(root, bin_fd) != python:
                return PytestMetadataSnapshot("python_unverified")
        if inspect_profile_python(profile) != python:
            return PytestMetadataSnapshot("python_unverified")
        return result
    except OSError:
        return PytestMetadataSnapshot("python_unverified")


def revalidate_profile_python(
    profile: DevelopmentExecutionProfile, expected: PythonFileSnapshot,
) -> bool:
    """Compare local metadata snapshots only; does not authorize a future launch."""
    if expected.state != "verified_metadata" or expected.target is None:
        return False
    return inspect_profile_python(profile) == expected


def verify_profile_file_binding(
    profile: DevelopmentExecutionProfile, expected: PythonFileSnapshot,
) -> Literal["matched_metadata", "stale", "unavailable"]:
    """Compare a retained metadata handle and current path; never launch a file."""
    if expected.state != "verified_metadata" or expected.target is None:
        return "stale"
    if os.name != "posix" or not all(
        hasattr(os, name) for name in ("O_PATH", "O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC")
    ):
        return "unavailable"
    name = expected.aliases[-1][2] if expected.aliases else "python"
    if PYTHON_BASENAME.fullmatch(name) is None:
        return "stale"
    try:
        with _root(profile.prefix) as root, _dir(root, "bin") as bin_fd:
            if _inspect_python_at(root, bin_fd) != expected:
                return "stale"
            fd = os.open(
                name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=bin_fd,
            )
            try:
                if FileIdentity.from_stat(os.fstat(fd)) != expected.target:
                    return "stale"
                if not revalidate_profile_python(profile, expected):
                    return "stale"
                if FileIdentity.from_stat(os.fstat(fd)) != expected.target:
                    return "stale"
                return "matched_metadata"
            finally:
                os.close(fd)
    except FileNotFoundError:
        return "stale"
    except OSError:
        return "unavailable"
