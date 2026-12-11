"""Bounded native Windows search over verified tree and file handles."""
from __future__ import annotations

import fnmatch
import time
from pathlib import Path
from threading import Event

from remote_mcp_commander.agent.windows_directory_handles import verified_file_info
from remote_mcp_commander.agent.windows_directory_tree import list_verified_tree
from remote_mcp_commander.agent.windows_file_handles import read_verified_windows_file
from remote_mcp_commander.protocol import FileSearchMatch, FileSearchResult

_MAX_FILE_BYTES = 1048576
_MAX_TOTAL_READ_BYTES = 16 * _MAX_FILE_BYTES
_MAX_PREVIEW_CHARS = 300
_DEADLINE_S = 10.0


def search_verified_windows(
    request_id: str,
    raw_root: str,
    query: str,
    *,
    roots: list[Path],
    mode: str,
    file_glob: str | None,
    case_sensitive: bool,
    max_results: int,
    include_hidden: bool,
    cancel_event: Event | None = None,
) -> FileSearchResult:
    limit = 2000 if cancel_event is not None else 200
    if mode not in {"files", "content"} or not 1 <= max_results <= limit:
        raise ValueError("invalid native search mode or result limit")
    if not 1 <= len(query) <= 256 or (file_glob is not None and len(file_glob) > 256):
        raise ValueError("invalid native search query")
    deadline = time.monotonic() + _DEADLINE_S

    def check_cancelled() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("search cancelled")

    check_cancelled()
    tree = list_verified_tree(
        request_id, raw_root, roots, depth=5, include_hidden=include_hidden,
        per_directory_limit=200, max_entries=2000, cancel_event=cancel_event,
        deadline=deadline,
    )
    check_cancelled()
    if tree.rejected:
        raise PermissionError(tree.error or "native search root rejected")
    root = Path(tree.path)
    matches: list[FileSearchMatch] = []
    needle = query if case_sensitive else query.casefold()
    pattern = file_glob if case_sensitive or file_glob is None else file_glob.casefold()
    scanned = 0
    remaining = _MAX_TOTAL_READ_BYTES
    truncated = tree.truncated or any(
        item.kind == "directory" and item.depth == 5 for item in tree.entries
    )
    for item in tree.entries:
        check_cancelled()
        if time.monotonic() >= deadline or len(matches) >= max_results:
            truncated = True
            break
        if item.kind != "file":
            continue
        scanned += 1
        name = item.name if case_sensitive else item.name.casefold()
        if pattern is not None and not fnmatch.fnmatchcase(name, pattern):
            continue
        if mode == "files":
            if needle not in name:
                continue
            try:
                info = verified_file_info(request_id, item.path, [root])
                if info.rejected or info.kind != "file":
                    truncated = True
                    continue
            except (OSError, ValueError, RuntimeError):
                truncated = True
                continue
            matches.append(FileSearchMatch(path=info.path))
            continue
        if item.size is not None and item.size > _MAX_FILE_BYTES:
            truncated = True
            continue
        if remaining <= 0:
            truncated = True
            break
        allowance = min(remaining, _MAX_FILE_BYTES)
        # Reserve the full allowance on failure, including failures after a read.
        remaining -= allowance
        try:
            snapshot = read_verified_windows_file(
                item.path, root, max_bytes=allowance, max_file_bytes=allowance,
            )
        except (OSError, ValueError, RuntimeError):
            truncated = True
            continue
        check_cancelled()
        remaining += allowance - len(snapshot.data)
        if not snapshot.eof:
            truncated = True
            continue
        if b"\x00" in snapshot.data:
            continue
        try:
            text = snapshot.data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        for line_number, line in enumerate(text.splitlines(), start=1):
            check_cancelled()
            if time.monotonic() >= deadline:
                truncated = True
                break
            haystack = line if case_sensitive else line.casefold()
            if needle in haystack:
                matches.append(FileSearchMatch(
                    path=snapshot.path, line=line_number, preview=line[:_MAX_PREVIEW_CHARS],
                ))
                if len(matches) >= max_results:
                    truncated = True
                    break
    check_cancelled()
    return FileSearchResult(
        request_id=request_id, matches=matches, scanned_files=scanned, truncated=truncated,
    )
