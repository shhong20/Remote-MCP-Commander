"""Bounded native Windows metadata and nonrecursive directory enumeration."""
from __future__ import annotations

import ctypes
import stat
import struct
from contextlib import contextmanager
from ctypes import wintypes
from datetime import UTC, datetime
from pathlib import Path

from remote_mcp_commander.agent.windows_file_handles import (
    _file_information,
    _final_path,
    _identity,
    _identity_from_information,
    _kernel32,
    _open_handle,
)
from remote_mcp_commander.agent.windows_paths import (
    parse_local_windows_path,
    resolve_existing_windows_path,
)
from remote_mcp_commander.protocol import DirectoryEntry, FileInfoResult

_HEADER = struct.Struct("<IIqqqqqqIII")
_FILE_FULL_DIRECTORY_INFO = 14
_FILE_FULL_DIRECTORY_RESTART_INFO = 15
_ERROR_NO_MORE_FILES = 18
_BUFFER_SIZE = 65536


def _modified(ticks: int) -> datetime:
    return datetime.fromtimestamp(ticks / 10_000_000 - 11_644_473_600, tz=UTC)


@contextmanager
def _verified_metadata_handle(raw: str, roots: list[Path], *, listing: bool):
    lexical = parse_local_windows_path(raw)
    base = None
    for root in roots:
        canonical = resolve_existing_windows_path(str(root))
        if (
            canonical != canonical.parent
            and lexical.parts[:len(canonical.parts)] == canonical.parts
        ):
            base = canonical
            break
    if base is None or not base.is_dir():
        raise PermissionError("path is outside configured roots")
    candidate = resolve_existing_windows_path(raw)
    if candidate.parts[:len(base.parts)] != base.parts:
        raise PermissionError("canonical path is outside configured roots")
    kernel = _kernel32()
    with _open_handle(kernel, base, directory=True) as root_handle:
        root_identity = _identity(kernel, root_handle)
        root_path = _final_path(kernel, root_handle)
        if root_path.parts != base.parts or not (
            root_identity.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
        ):
            raise PermissionError("root handle does not match configured directory")
        # BACKUP_SEMANTICS permits directory and regular file metadata opens.
        with _open_handle(kernel, candidate, directory=True, list_entries=listing) as handle:
            identity = _identity(kernel, handle)
            path = _final_path(kernel, handle)
            directory = bool(identity.attributes & stat.FILE_ATTRIBUTE_DIRECTORY)
            if (
                path.parts != candidate.parts
                or path.parts[:len(root_path.parts)] != root_path.parts
                or identity.volume != root_identity.volume
                or (not directory and identity.links != 1)
                or (listing and not directory)
            ):
                raise PermissionError("invalid directory or file metadata scope")
            yield kernel, handle, path, identity
            if (
                _identity(kernel, handle) != identity
                or _final_path(kernel, handle).parts != path.parts
                or _identity(kernel, root_handle) != root_identity
                or _final_path(kernel, root_handle).parts != root_path.parts
            ):
                raise PermissionError("directory or file changed during metadata read")


def _directory_records(buffer: bytes):
    """Parse FILE_FULL_DIR_INFO records without trusting offsets or name lengths."""
    offset = 0
    while offset + _HEADER.size <= len(buffer):
        fields = _HEADER.unpack_from(buffer, offset)
        next_offset, _, _, _, modified, _, size, _, attributes, name_length, _ = fields
        start = offset + _HEADER.size
        end = start + name_length
        if not name_length or name_length % 2 or end > len(buffer):
            raise OSError("invalid Windows directory record name")
        if next_offset and (
            next_offset % 8 or next_offset < _HEADER.size + name_length
            or offset + next_offset + _HEADER.size > len(buffer)
        ):
            raise OSError("invalid Windows directory record offset")
        name = buffer[start:end].decode("utf-16-le")
        yield name, modified, size, attributes
        if not next_offset:
            return
        offset += next_offset
    raise OSError("truncated Windows directory record")


def _list_verified_directory(
    raw: str, roots: list[Path], *, limit: int, include_hidden: bool,
) -> tuple[str, list[DirectoryEntry], bool, int]:
    if not 1 <= limit <= 500:
        raise ValueError("invalid native directory limit")
    entries: list[DirectoryEntry] = []
    scanned = 0
    truncated = False
    with _verified_metadata_handle(raw, roots, listing=True) as (kernel, handle, path, _):
        query = kernel.GetFileInformationByHandleEx
        query.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        query.restype = wintypes.BOOL
        info_class = _FILE_FULL_DIRECTORY_RESTART_INFO
        while not truncated:
            buffer = ctypes.create_string_buffer(_BUFFER_SIZE)
            if not query(handle, info_class, buffer, len(buffer)):
                error = ctypes.get_last_error()
                if error == _ERROR_NO_MORE_FILES:
                    break
                raise ctypes.WinError(error)
            info_class = _FILE_FULL_DIRECTORY_INFO
            for name, modified, size, attrs in _directory_records(buffer.raw):
                if name in {".", ".."}:
                    continue
                scanned += 1
                if scanned > limit:
                    truncated = True
                    break
                if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    continue
                if not include_hidden and (
                    name.startswith(".") or attrs & stat.FILE_ATTRIBUTE_HIDDEN
                ):
                    continue
                try:
                    if "/" in name or "\\" in name:
                        continue
                    parse_local_windows_path(str(path / name))
                except ValueError:
                    continue
                directory = bool(attrs & stat.FILE_ATTRIBUTE_DIRECTORY)
                entries.append(DirectoryEntry(
                    name=name, path=str(path / name),
                    kind="directory" if directory else "file",
                    size=None if directory else size,
                    modified_at=_modified(modified),
                ))
        entries.sort(key=lambda item: (item.kind != "directory", item.name.casefold(), item.name))
        return str(path), entries, truncated, scanned


def list_verified_directory(
    raw: str, roots: list[Path], *, limit: int,
) -> tuple[str, list[DirectoryEntry], bool]:
    path, entries, truncated, _ = _list_verified_directory(
        raw, roots, limit=limit, include_hidden=True,
    )
    return path, entries, truncated


def verified_file_info(request_id: str, raw: str, roots: list[Path]) -> FileInfoResult:
    with _verified_metadata_handle(raw, roots, listing=False) as (kernel, handle, path, identity):
        information = _file_information(kernel, handle)
        if _identity_from_information(information) != identity:
            raise PermissionError("file changed during metadata read")
        directory = bool(identity.attributes & stat.FILE_ATTRIBUTE_DIRECTORY)
        creation = information.ftCreationTime
        access = information.ftLastAccessTime
        created_ticks = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
        accessed_ticks = (access.dwHighDateTime << 32) | access.dwLowDateTime
        return FileInfoResult(
            request_id=request_id, path=str(path),
            kind="directory" if directory else "file",
            size=None if directory else identity.size,
            modified_at=_modified(identity.modified_ticks),
            mode=None,  # POSIX permission bits do not describe Windows ACLs.
            created_at=_modified(created_ticks) if created_ticks else None,
            accessed_at=_modified(accessed_ticks) if accessed_ticks else None,
            link_count=identity.links,
            hidden=bool(identity.attributes & stat.FILE_ATTRIBUTE_HIDDEN),
            read_only_attribute=bool(identity.attributes & stat.FILE_ATTRIBUTE_READONLY),
            filesystem_id=str(identity.volume),
            file_id=str(identity.index),
        )
