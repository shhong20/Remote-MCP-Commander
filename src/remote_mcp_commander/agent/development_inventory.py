"""Opt-in, bounded metadata-only development inventory (POSIX)."""
from __future__ import annotations

import json
import os
import re
import stat
from contextlib import contextmanager
from itertools import islice
from pathlib import Path

from remote_mcp_commander.config import Settings
from remote_mcp_commander.protocol import DevelopmentEnvironment, DevelopmentInventory

MAX_ROOTS = 8
MAX_ENVS = 32
MAX_ENTRIES = 512
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
VERSION = r"[0-9]{1,5}(?:\.[0-9]{1,5}){1,2}"
PYTHON = re.compile(rf"python-({VERSION})-[^/]+\.json")
PYTEST = re.compile(rf"pytest-({VERSION})-[^/]+\.json")


@contextmanager
def _dir(parent: int, name: str):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _root(path: Path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _names(fd: int, *, directories: bool):
    with os.scandir(fd) as entries:
        page = list(islice(entries, MAX_ENTRIES + 1))
        names = [
            e.name for e in page[:MAX_ENTRIES]
            if (e.is_dir(follow_symlinks=False) if directories
                else e.is_file(follow_symlinks=False))
        ]
    return sorted(names), len(page) > MAX_ENTRIES


def _inspect(fd: int, index: int, name: str):
    try:
        with _dir(fd, "conda-meta") as meta:
            names, cut = _names(meta, directories=False)
    except FileNotFoundError:
        try:
            info = os.stat("pyvenv.cfg", dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return None, False
        if not stat.S_ISREG(info.st_mode):
            return None, False
        return DevelopmentEnvironment(root_index=index, name=name, kind="venv"), False

    def versions(pattern):
        found = {m.group(1) for n in names if (m := pattern.fullmatch(n))}
        return sorted(found)[:8]

    return DevelopmentEnvironment(
        root_index=index, name=name, kind="conda",
        python_metadata_versions=versions(PYTHON),
        pytest_metadata_versions=versions(PYTEST),
    ), cut


def _absolute(value: str) -> Path:
    p = Path(value)
    if not p.is_absolute() or ".." in p.parts or p == p.parent or p.anchor != "/":
        raise ValueError("invalid inventory directory")
    return p


def _roots(settings: Settings) -> list[Path]:
    roots = json.loads(settings.development_environment_roots_json)
    allowed = json.loads(settings.allowed_roots_json)
    if not isinstance(roots, list) or not isinstance(allowed, list):
        raise ValueError("invalid inventory roots")
    if len(roots) > MAX_ROOTS or not all(isinstance(x, str) for x in roots + allowed):
        raise ValueError("invalid inventory roots")
    candidates = [_absolute(x) for x in roots]
    if not candidates:
        return []
    boundaries = [_absolute(x) for x in allowed]
    if not all(any(p.is_relative_to(b) for b in boundaries) for p in candidates):
        raise ValueError("inventory outside explicit allowed roots")
    return candidates


def discover_development_inventory(settings: Settings) -> DevelopmentInventory:
    if not settings.personal_mode or os.name != "posix":
        return DevelopmentInventory(state="disabled")
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        return DevelopmentInventory(state="disabled")
    try:
        roots = _roots(settings)
    except (ValueError, TypeError):
        return DevelopmentInventory(state="invalid_configuration")
    if not roots:
        return DevelopmentInventory(state="disabled")

    results: list[DevelopmentEnvironment] = []
    truncated = False
    unreadable = 0
    remaining = MAX_ENVS
    for index, path in enumerate(roots):
        if remaining <= 0:
            truncated = True
            break
        try:
            with _root(path) as fd:
                remaining -= 1
                item, cut = _inspect(fd, index, "root")
                truncated |= cut
                if item is not None:
                    results.append(item)
                if item is None or item.kind != "conda":
                    continue
                try:
                    with _dir(fd, "envs") as envs:
                        names, cut = _names(envs, directories=True)
                        truncated |= cut
                        for name in names:
                            if not SAFE_NAME.fullmatch(name):
                                continue
                            if remaining <= 0:
                                truncated = True
                                break
                            remaining -= 1
                            try:
                                with _dir(envs, name) as child:
                                    item, cut = _inspect(child, index, name)
                                truncated |= cut
                                if item is not None:
                                    results.append(item)
                            except OSError:
                                unreadable += 1
                except FileNotFoundError:
                    pass
        except OSError:
            unreadable += 1
    return DevelopmentInventory(
        state="partial" if unreadable or truncated else "complete",
        environments=results, truncated=truncated, unreadable_count=unreadable,
    )
