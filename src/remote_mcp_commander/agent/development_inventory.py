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
MAX_METADATA_ENTRIES = 8192
MAX_TOTAL_METADATA_ENTRIES = 65536
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
VERSION = r"[0-9]{1,5}(?:\.[0-9]{1,5}){1,2}"
PYTHON = re.compile(rf"python-({VERSION})-[^/]+\.json")
PYTEST = re.compile(rf"pytest-({VERSION})-[^/]+\.json")
PYTEST_DIST = re.compile(rf"pytest-({VERSION})\.dist-info")
PYTHON_LIB = re.compile(r"python([0-9]{1,5}\.[0-9]{1,5})")
MAX_PYTHON_LIBS = 8
MAX_CFG_BYTES = 4096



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


class _MetadataBudget:
    def __init__(self):
        self.remaining = MAX_TOTAL_METADATA_ENTRIES


def _metadata_names(
    fd: int, patterns: tuple[re.Pattern[str], ...], *,
    directories: bool, budget: _MetadataBudget,
) -> tuple[list[str], bool]:
    """Scan names within a separate shared budget; stat only matching entries."""
    names: list[str] = []
    limit = min(MAX_METADATA_ENTRIES, budget.remaining)
    if limit <= 0:
        return [], True
    with os.scandir(fd) as entries:
        for index, entry in enumerate(islice(entries, limit + 1)):
            if index == limit:
                return sorted(names), True
            budget.remaining -= 1
            if not any(pattern.fullmatch(entry.name) for pattern in patterns):
                continue
            if (entry.is_dir(follow_symlinks=False) if directories
                    else entry.is_file(follow_symlinks=False)):
                names.append(entry.name)
    return sorted(names), False


def _venv_version(fd: int) -> tuple[list[str], bool]:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open("pyvenv.cfg", flags, dir_fd=fd), "rb") as cfg:
        if not stat.S_ISREG(os.fstat(cfg.fileno()).st_mode):
            return [], True
        raw = cfg.read(MAX_CFG_BYTES + 1)
    return _parse_venv_version(raw)


def _parse_venv_version(raw: bytes) -> tuple[list[str], bool]:
    if len(raw) > MAX_CFG_BYTES:
        return [], True
    versions = set()
    incomplete = False
    for line in raw.decode("utf-8", errors="replace").splitlines():
        key, sep, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not sep or key not in {"version", "version_info"}:
            continue
        if key == "version_info":
            # virtualenv uses a five-part interpreter version tuple.
            # Do not represent prerelease metadata as a final release.
            match = re.fullmatch(r"([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5})\.final\.0", value)
            if match:
                value = match.group(1)
        if re.fullmatch(VERSION, value):
            versions.add(value)
        else:
            incomplete = True
    # Conflicting markers are observations, not a selected runtime version.
    return sorted(versions)[:8], incomplete or len(versions) > 8


def _pip_pytest_versions(fd: int, budget: _MetadataBudget) -> tuple[list[str], bool]:
    found: set[str] = set()
    try:
        with _dir(fd, "lib") as lib:
            candidates, cut = _metadata_names(
                lib, (PYTHON_LIB,), directories=True, budget=budget,
            )
            cut |= len(candidates) > MAX_PYTHON_LIBS
            for name in candidates[:MAX_PYTHON_LIBS]:
                try:
                    with _dir(lib, name) as python_lib, _dir(python_lib, "site-packages") as site:
                        entries, clipped = _metadata_names(
                            site, (PYTEST_DIST,), directories=True, budget=budget,
                        )
                        cut |= clipped
                        for entry in entries:
                            match = PYTEST_DIST.fullmatch(entry)
                            if match:
                                found.add(match.group(1))
                except FileNotFoundError:
                    continue
                except OSError:
                    cut = True
    except FileNotFoundError:
        return [], False
    except OSError:
        return [], True
    return sorted(found)[:8], cut or len(found) > 8


def _inspect(fd: int, index: int, name: str, budget: _MetadataBudget):
    try:
        with _dir(fd, "conda-meta") as meta:
            names, cut = _metadata_names(
                meta, (PYTHON, PYTEST), directories=False, budget=budget,
            )
    except FileNotFoundError:
        try:
            info = os.stat("pyvenv.cfg", dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return None, False
        if not stat.S_ISREG(info.st_mode):
            return None, False
        python, cut = _venv_version(fd)
        pytest, pip_cut = _pip_pytest_versions(fd, budget)
        return DevelopmentEnvironment(
            root_index=index, name=name, kind="venv",
            python_metadata_versions=python,
            pytest_metadata_versions=pytest,
        ), cut or pip_cut

    def versions(pattern):
        found = {m.group(1) for n in names if (m := pattern.fullmatch(n))}
        return sorted(found)

    pip_versions, pip_cut = _pip_pytest_versions(fd, budget)
    python_versions = versions(PYTHON)
    pytest_versions = sorted(set(versions(PYTEST)) | set(pip_versions))
    return DevelopmentEnvironment(
        root_index=index, name=name, kind="conda",
        python_metadata_versions=python_versions[:8],
        pytest_metadata_versions=pytest_versions[:8],
    ), cut or pip_cut or len(pytest_versions) > 8 or len(python_versions) > 8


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
    if not settings.personal_mode:
        return DevelopmentInventory(state="disabled")
    if os.name == "nt":
        from remote_mcp_commander.agent.windows_development_inventory import (
            discover_windows_inventory,
        )

        return discover_windows_inventory(settings)
    if os.name != "posix":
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
    budget = _MetadataBudget()
    for index, path in enumerate(roots):
        if remaining <= 0:
            truncated = True
            break
        try:
            with _root(path) as fd:
                remaining -= 1
                item, cut = _inspect(fd, index, "root", budget)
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
                                    item, cut = _inspect(child, index, name, budget)
                                truncated |= cut
                                if item is not None:
                                    results.append(item)
                            except OSError:
                                unreadable += 1
                except FileNotFoundError:
                    pass
        except OSError:
            unreadable += 1
    # Multiple metadata versions do not establish which runtime is active.
    # Preserve all bounded observations, but distinguish conflict from a clipped scan.
    conflict = any(
        len(item.python_metadata_versions) > 1 or len(item.pytest_metadata_versions) > 1
        for item in results
    )
    return DevelopmentInventory(
        state="partial" if unreadable or truncated or conflict else "complete",
        environments=results, truncated=truncated, unreadable_count=unreadable,
    )
