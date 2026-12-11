"""Bounded Windows tree traversal using verified, nonrecursive directory reads."""
from __future__ import annotations

import time
from pathlib import Path
from threading import Event

from remote_mcp_commander.agent.windows_directory_handles import _list_verified_directory
from remote_mcp_commander.protocol import DirectoryTreeEntry, DirectoryTreeResult

_MAX_DIRECTORY_VISITS = 256
_MAX_INSPECTED_ENTRIES = 10000
_COOPERATIVE_DEADLINE_S = 10.0


def list_verified_tree(
    request_id: str,
    raw: str,
    roots: list[Path],
    *,
    depth: int,
    include_hidden: bool,
    per_directory_limit: int,
    max_entries: int,
    cancel_event: Event | None = None,
    deadline: float | None = None,
) -> DirectoryTreeResult:
    if not (
        1 <= depth <= 5 and 1 <= per_directory_limit <= 200 and 1 <= max_entries <= 2000
    ):
        raise ValueError("invalid native tree bounds")

    entries: list[DirectoryTreeEntry] = []
    visited: set[tuple[str, ...]] = set()
    scanned_directories = 0
    inspected = 0
    truncated = False
    local_deadline = time.monotonic() + _COOPERATIVE_DEADLINE_S
    deadline = min(deadline, local_deadline) if deadline is not None else local_deadline

    def check_cancelled() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("search cancelled")
    root_path: Path | None = None

    def visit(raw_directory: str, current_depth: int) -> None:
        nonlocal scanned_directories, inspected, truncated, root_path
        check_cancelled()
        if (
            len(entries) >= max_entries
            or scanned_directories >= _MAX_DIRECTORY_VISITS
            or inspected >= _MAX_INSPECTED_ENTRIES - 1
            or time.monotonic() >= deadline
        ):
            truncated = True
            return
        # Reserve one extra inspected record for detecting truncation.
        limit = min(per_directory_limit, _MAX_INSPECTED_ENTRIES - inspected - 1)
        scanned_directories += 1
        try:
            canonical, items, limited, scanned = _list_verified_directory(
                raw_directory, roots if root_path is None else [root_path],
                limit=limit, include_hidden=include_hidden,
            )
        except (OSError, ValueError, RuntimeError):
            if root_path is None:
                raise
            # Charge a failed visit its entire allowance: failures must not
            # bypass the global inspection budget.
            inspected += limit + 1
            truncated = True
            return
        check_cancelled()
        inspected += scanned
        current = Path(canonical)
        if root_path is None:
            root_path = current
        if current.parts in visited or current.parts[:len(root_path.parts)] != root_path.parts:
            truncated = True
            return
        visited.add(current.parts)
        truncated |= limited
        children: list[str] = []
        for item in items:
            check_cancelled()
            if len(entries) >= max_entries or time.monotonic() >= deadline:
                truncated = True
                break
            absolute = Path(item.path)
            if absolute.parent.parts != current.parts:
                truncated = True
                continue
            entries.append(DirectoryTreeEntry(
                name=item.name, path=item.path,
                relative_path=absolute.relative_to(root_path).as_posix(),
                kind=item.kind, depth=current_depth, size=item.size,
                modified_at=item.modified_at,
            ))
            if item.kind == "directory" and current_depth < depth:
                children.append(item.path)
        for child in children:
            if (
                len(entries) >= max_entries or scanned_directories >= _MAX_DIRECTORY_VISITS
                or inspected >= _MAX_INSPECTED_ENTRIES - 1 or time.monotonic() >= deadline
            ):
                truncated = True
                break
            visit(child, current_depth + 1)

    visit(raw, 1)
    check_cancelled()
    if root_path is None:
        raise OSError("native tree root could not be verified")
    return DirectoryTreeResult(
        request_id=request_id, path=str(root_path), entries=entries,
        scanned_directories=scanned_directories, truncated=truncated,
    )
