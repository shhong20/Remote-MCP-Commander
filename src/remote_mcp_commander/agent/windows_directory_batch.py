"""Bounded local Windows directory creation and create-only tree copy."""
from __future__ import annotations

import hashlib
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_copy import (
    _ORDINARY_ATTRIBUTES,
    copy_verified_windows_file,
)
from remote_mcp_commander.agent.windows_directory_create import (
    DirectoryCreation,
    _validate_directory_target,
    create_verified_windows_directory,
)
from remote_mcp_commander.agent.windows_directory_handles import _list_verified_directory
from remote_mcp_commander.agent.windows_file_handles import (
    _final_path,
    _identity,
    _kernel32,
    _open_handle,
)
from remote_mcp_commander.agent.windows_paths import resolve_existing_windows_path
from remote_mcp_commander.agent.windows_recovery_journal import _snapshot_metadata
from remote_mcp_commander.agent.windows_security_metadata import security_descriptor_sddl

_MAX_MISSING = 8
_MAX_DEPTH = 4
_MAX_ENTRIES = 64
_MAX_TOTAL_BYTES = 64 * 1048576


@dataclass(frozen=True)
class DirectoryStamp:
    path: str
    volume: int
    file_index: str
    security_sha256: str


@dataclass(frozen=True)
class DirectoryPathPlan:
    root: str
    target: str
    existing: tuple[DirectoryStamp, ...]
    missing: tuple[str, ...]


@dataclass(frozen=True)
class TreeCopyEntry:
    relative: tuple[str, ...]
    kind: str
    volume: int
    file_index: str
    size: int
    security_sha256: str
    sha256: str = ""


@dataclass(frozen=True)
class TreeCopyPlan:
    root: str
    source: str
    destination: str
    destination_parent: DirectoryStamp
    entries: tuple[TreeCopyEntry, ...]
    total_bytes: int


def _base(root: Path) -> Path:
    base = resolve_existing_windows_path(str(root))
    if base == base.parent or not base.is_dir():
        raise PermissionError("a non-volume configured directory is required")
    return base


def _within(raw: str, base: Path) -> Path:
    lexical = _validate_directory_target(raw)
    if (
        lexical.parts[:len(base.parts)] != base.parts
        or len(lexical.parts) <= len(base.parts)
    ):
        raise PermissionError("directory target is outside configured root")
    return Path(lexical)


def _directory_stamp(path: Path, base: Path) -> DirectoryStamp:
    canonical = resolve_existing_windows_path(str(path))
    if canonical.parts != path.parts or canonical.parts[:len(base.parts)] != base.parts:
        raise PermissionError("directory path is outside verified root")
    kernel = _kernel32()
    with _open_handle(kernel, canonical, directory=True, read_security=True) as handle:
        before = _identity(kernel, handle)
        security = security_descriptor_sddl(handle)
        if (
            not before.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
            or _final_path(kernel, handle).parts != path.parts
            or _identity(kernel, handle) != before
            or security_descriptor_sddl(handle) != security
        ):
            raise PermissionError("directory identity or security changed")
        return DirectoryStamp(
            str(path), before.volume, str(before.index),
            hashlib.sha256(security.encode()).hexdigest(),
        )


def plan_directory_path(raw: str, root: Path) -> DirectoryPathPlan:
    """Read-only plan: existing canonical prefix and at most eight new names."""
    base = _base(root)
    target = _within(raw, base)
    existing = [_directory_stamp(base, base)]
    missing = []
    for depth in range(len(base.parts) + 1, len(target.parts) + 1):
        path = Path(*target.parts[:depth])
        if missing:
            missing.append(str(path))
        else:
            try:
                path.lstat()
            except FileNotFoundError:
                missing.append(str(path))
            else:
                stamp = _directory_stamp(path, base)
                if stamp.volume != existing[0].volume:
                    raise PermissionError("directory path crosses volumes")
                existing.append(stamp)
        if len(missing) > _MAX_MISSING:
            raise ValueError("too many new directory levels")
    if not missing:
        raise FileExistsError("directory target already exists")
    return DirectoryPathPlan(str(base), str(target), tuple(existing), tuple(missing))


def create_directory_path(
    plan: DirectoryPathPlan, root: Path, *, exclusive_maintenance: bool = False,
    _before_step: Callable[[str, str], None] | None = None,
    _after_step: Callable[[str, str], None] | None = None,
) -> tuple[DirectoryCreation, ...]:
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    if plan_directory_path(plan.target, root) != plan:
        raise PermissionError("directory creation plan changed")
    created = []
    base = Path(plan.root)
    for raw in plan.missing:
        for stamp in plan.existing:
            if _directory_stamp(Path(stamp.path), base) != stamp:
                raise PermissionError("existing directory prefix changed")
        for item in created:
            if _directory_stamp(Path(item.path), base) != DirectoryStamp(
                item.path, item.volume, item.file_index, item.security_sha256,
            ):
                raise PermissionError("created directory prefix changed")
        if _before_step is not None:
            _before_step(raw, "directory")
        created.append(create_verified_windows_directory(
            raw, base, exclusive_maintenance=True,
        ))
        if _after_step is not None:
            _after_step(raw, "directory")
    return tuple(created)


def plan_tree_copy(source: str, destination: str, root: Path) -> TreeCopyPlan:
    """Read-only manifest; refuses truncation and any skipped directory entry."""
    base = _base(root)
    src = _within(source, base)
    dst = _within(destination, base)
    src_key = tuple(part.casefold() for part in src.parts)
    dst_key = tuple(part.casefold() for part in dst.parts)
    if src_key == dst_key[:len(src_key)] or dst_key == src_key[:len(dst_key)]:
        raise PermissionError("source and destination trees must be disjoint")
    parent = _directory_stamp(dst.parent, base)
    try:
        dst.lstat()
    except FileNotFoundError:
        pass
    else:
        raise FileExistsError("tree destination already exists")
    entries: list[TreeCopyEntry] = []
    total = 0

    def visit(path: Path, relative: tuple[str, ...]) -> None:
        nonlocal total
        if len(relative) > _MAX_DEPTH or len(entries) >= _MAX_ENTRIES:
            raise ValueError("tree copy manifest exceeds bounds")
        _validate_directory_target(str(path))
        _validate_directory_target(str(dst.joinpath(*relative)))
        stamp = _directory_stamp(path, base)
        if stamp.volume != parent.volume:
            raise PermissionError("tree copy crosses volumes")
        entries.append(TreeCopyEntry(
            relative, "directory", stamp.volume, stamp.file_index, 0, stamp.security_sha256,
        ))
        canonical, items, truncated, scanned = _list_verified_directory(
            str(path), [base], limit=_MAX_ENTRIES, include_hidden=True,
        )
        if truncated or scanned != len(items) or Path(canonical).parts != path.parts:
            raise PermissionError("tree contains unsupported or unenumerated entries")
        for item in items:
            if len(entries) >= _MAX_ENTRIES or len(relative) >= _MAX_DEPTH:
                raise ValueError("tree copy manifest exceeds bounds")
            child = Path(item.path)
            if child.parent.parts != path.parts:
                raise PermissionError("invalid tree entry path")
            key = (*relative, child.name)
            _validate_directory_target(str(child))
            _validate_directory_target(str(dst.joinpath(*key)))
            if item.kind == "directory":
                visit(child, key)
            else:
                _, identity, digest, security = _snapshot_metadata(str(child), base)
                if identity.volume != parent.volume or identity.attributes & ~_ORDINARY_ATTRIBUTES:
                    raise PermissionError("unsupported tree file attributes or volume")
                total += identity.size
                if total > _MAX_TOTAL_BYTES:
                    raise ValueError("tree copy exceeds total byte limit")
                entries.append(TreeCopyEntry(
                    key, "file", identity.volume, str(identity.index),
                    identity.size, security, digest,
                ))
        if _directory_stamp(path, base) != stamp:
            raise PermissionError("source directory changed during planning")

    visit(src, ())
    return TreeCopyPlan(str(base), str(src), str(dst), parent, tuple(entries), total)


def execute_tree_copy(
    plan: TreeCopyPlan, root: Path, *, exclusive_maintenance: bool = False,
    _before_step: Callable[[str, str], None] | None = None,
    _after_step: Callable[[str, str], None] | None = None,
) -> int:
    """Create a new tree after exact manifest review. Never merge or roll back.

    A failed batch may leave a partial destination. External quiescence and
    protected roots are required for every operation. No remote exposure.
    """
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    if plan_tree_copy(plan.source, plan.destination, root) != plan:
        raise PermissionError("tree copy plan changed")
    base = Path(plan.root)
    source = Path(plan.source)
    destination = Path(plan.destination)
    created: dict[tuple[str, ...], DirectoryStamp] = {}
    copied = 0
    for entry in plan.entries:
        src = source.joinpath(*entry.relative)
        dst = destination.joinpath(*entry.relative)
        if _directory_stamp(destination.parent, base) != plan.destination_parent:
            raise PermissionError("destination parent changed")
        for key, stamp in created.items():
            if _directory_stamp(destination.joinpath(*key), base) != stamp:
                raise PermissionError("created destination directory changed")
        if entry.kind == "directory":
            expected = DirectoryStamp(
                str(src), entry.volume, entry.file_index, entry.security_sha256,
            )
            if _directory_stamp(src, base) != expected:
                raise PermissionError("source directory changed")
            if _before_step is not None:
                _before_step(str(dst), "directory")
            result = create_verified_windows_directory(
                str(dst), base, exclusive_maintenance=True,
            )
            if result.security_sha256 != entry.security_sha256:
                raise PermissionError("destination directory security differs; review partial tree")
            created[entry.relative] = DirectoryStamp(
                result.path, result.volume, result.file_index, result.security_sha256,
            )
        else:
            if _before_step is not None:
                _before_step(str(dst), "file")
            copy_verified_windows_file(
                str(src), str(dst), base, expected_sha256=entry.sha256,
                expected_snapshot=(
                    entry.volume, entry.file_index, entry.size, entry.security_sha256,
                ),
            )
            copied += 1
        if _after_step is not None:
            _after_step(str(dst), entry.kind)
    return copied
