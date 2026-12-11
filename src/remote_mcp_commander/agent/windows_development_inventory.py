"""Bounded Windows environment metadata helpers; no command execution."""
from __future__ import annotations

import json
from pathlib import Path

from remote_mcp_commander.agent.windows_directory_handles import list_verified_directory
from remote_mcp_commander.agent.windows_paths import parse_local_windows_path
from remote_mcp_commander.config import Settings

WINDOWS_LIST_LIMIT = 500


def configured_inventory_roots(settings: Settings):
    roots = json.loads(settings.development_environment_roots_json)
    allowed = json.loads(settings.allowed_roots_json)
    if not isinstance(roots, list) or not isinstance(allowed, list):
        raise ValueError("invalid inventory roots")
    if len(roots) > 8 or not all(isinstance(x, str) for x in roots + allowed):
        raise ValueError("invalid inventory roots")
    if not roots:
        return []
    boundaries = [parse_local_windows_path(value) for value in allowed]
    result = []
    for raw in roots:
        path = parse_local_windows_path(raw)
        boundary = next((
            b for b in boundaries
            if b != b.parent and path.parts[:len(b.parts)] == b.parts
        ), None)
        if path == path.parent or boundary is None:
            raise ValueError("inventory outside explicit non-volume allowed roots")
        result.append((path, boundary))
    return result


def list_inventory_directory(path: Path, root: Path):
    _, entries, cut = list_verified_directory(
        str(path), [root], limit=WINDOWS_LIST_LIMIT,
    )
    return entries, cut


def metadata_versions(entries, pattern, kind: str) -> set[str]:
    return {
        match.group(1) for entry in entries
        if entry.kind == kind and (match := pattern.fullmatch(entry.name))
    }

def inspect_windows_environment(path: Path, root: Path, index: int, name: str):
    from remote_mcp_commander.agent.development_inventory import (
        MAX_CFG_BYTES,
        PYTEST,
        PYTEST_DIST,
        PYTHON,
        _parse_venv_version,
    )
    from remote_mcp_commander.agent.windows_file_handles import read_verified_windows_file
    from remote_mcp_commander.protocol import DevelopmentEnvironment

    try:
        metadata, cut = list_inventory_directory(path / "conda-meta", root)
    except FileNotFoundError:
        try:
            marker = read_verified_windows_file(
                str(path / "pyvenv.cfg"), root,
                max_bytes=MAX_CFG_BYTES, max_file_bytes=MAX_CFG_BYTES,
            )
        except FileNotFoundError:
            return None, False
        python, cut = _parse_venv_version(marker.data)
        pytest = set()
        kind = "venv"
    else:
        python = sorted(metadata_versions(metadata, PYTHON, "file"))
        pytest = metadata_versions(metadata, PYTEST, "file")
        kind = "conda"

    try:
        site, site_cut = list_inventory_directory(path / "Lib" / "site-packages", root)
        pytest |= metadata_versions(site, PYTEST_DIST, "directory")
        cut |= site_cut
    except FileNotFoundError:
        pass
    return DevelopmentEnvironment(
        root_index=index, name=name, kind=kind,
        python_metadata_versions=python[:8],
        pytest_metadata_versions=sorted(pytest)[:8],
    ), cut or len(python) > 8 or len(pytest) > 8

def discover_windows_inventory(settings: Settings):
    from remote_mcp_commander.agent.development_inventory import MAX_ENVS, SAFE_NAME
    from remote_mcp_commander.agent.windows_paths import resolve_windows_workspace
    from remote_mcp_commander.protocol import DevelopmentInventory

    if not settings.personal_mode or not settings.windows_verified_read_enabled:
        return DevelopmentInventory(state="disabled")
    try:
        configured = configured_inventory_roots(settings)
    except (ValueError, TypeError, RecursionError):
        return DevelopmentInventory(state="invalid_configuration")
    if not configured:
        return DevelopmentInventory(state="disabled")
    results = []
    truncated = False
    unreadable = 0
    remaining = MAX_ENVS
    for index, (path, boundary) in enumerate(configured):
        if remaining <= 0:
            truncated = True
            break
        remaining -= 1
        try:
            root = resolve_windows_workspace(str(path), [Path(boundary)])
            item, cut = inspect_windows_environment(root, root, index, "root")
            truncated |= cut
            if item is not None:
                results.append(item)
            if item is None or item.kind != "conda":
                continue
            try:
                entries, cut = list_inventory_directory(root / "envs", root)
            except FileNotFoundError:
                continue
            truncated |= cut
            for entry in entries:
                if entry.kind != "directory" or not SAFE_NAME.fullmatch(entry.name):
                    continue
                if remaining <= 0:
                    truncated = True
                    break
                remaining -= 1
                try:
                    item, cut = inspect_windows_environment(
                        root / "envs" / entry.name, root, index, entry.name,
                    )
                    truncated |= cut
                    if item is not None:
                        results.append(item)
                except (OSError, ValueError):
                    unreadable += 1
        except (OSError, ValueError):
            unreadable += 1
    conflict = any(
        len(item.python_metadata_versions) > 1 or len(item.pytest_metadata_versions) > 1
        for item in results
    )
    return DevelopmentInventory(
        state="partial" if unreadable or truncated or conflict else "complete",
        environments=results, truncated=truncated, unreadable_count=unreadable,
    )
