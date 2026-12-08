"""Local-only verified Windows file rename, without target replacement."""
from __future__ import annotations

import ctypes
import hashlib
import secrets
import stat
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_copy import (
    _ORDINARY_ATTRIBUTES,
    _validate_copy_paths,
)
from remote_mcp_commander.agent.windows_file_handles import (
    _final_path,
    _identity,
    _kernel32,
    _open_handle,
    _read_prefix,
)
from remote_mcp_commander.agent.windows_new_upload import MAX_UPLOAD_BYTES
from remote_mcp_commander.agent.windows_paths import (
    parse_local_windows_path,
    resolve_existing_windows_path,
)
from remote_mcp_commander.agent.windows_replace_commit import _rename_no_replace
from remote_mcp_commander.agent.windows_security_metadata import (
    require_default_stream_only,
    security_descriptor_sddl,
)


@dataclass(frozen=True)
class WindowsMoveResult:
    source: str
    destination: str
    size: int
    sha256: str
    volume: int
    file_index: str
    security_sha256: str


def move_verified_windows_file(
    source: str, destination: str, root: Path, *, expected_sha256: str,
    exclusive_maintenance: bool = False,
) -> WindowsMoveResult:
    """Rename a verified ordinary file within its current directory.

    This initial primitive deliberately excludes cross-directory moves to
    avoid changing inherited access semantics. The caller must ensure a
    protected, externally quiesced workspace. No remote handler, overwrite,
    copy/delete fallback or automatic rollback is provided.
    """
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    _validate_copy_paths(source, destination, expected_sha256)
    src = parse_local_windows_path(source)
    dst = parse_local_windows_path(destination)
    if src.parent.parts != dst.parent.parts:
        raise PermissionError("move must remain in the same directory")
    base = resolve_existing_windows_path(str(root))
    path = resolve_existing_windows_path(source)
    parent = resolve_existing_windows_path(str(path.parent))
    if (
        base == base.parent or not base.is_dir()
        or parent.parts[:len(base.parts)] != base.parts
        or parent.parts != dst.parent.parts
        or path.parts != src.parts
    ):
        raise PermissionError("move is outside verified root or path")
    target = parent / dst.name
    kernel = _kernel32()
    with ExitStack() as stack:
        directories = []
        for depth in range(len(base.parts), len(parent.parts) + 1):
            directory = Path(*parent.parts[:depth])
            handle = stack.enter_context(_open_handle(kernel, directory, directory=True))
            identity = _identity(kernel, handle)
            if (
                not identity.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
                or _final_path(kernel, handle).parts != directory.parts
                or directories and identity.volume != directories[0][2][0]
            ):
                raise PermissionError("move directory handle mismatch")
            directories.append((
                directory, handle, (identity.volume, identity.index, identity.attributes),
            ))

        def verify_directories() -> None:
            for directory, handle, expected in directories:
                current = _identity(kernel, handle)
                if (
                    (current.volume, current.index, current.attributes) != expected
                    or _final_path(kernel, handle).parts != directory.parts
                ):
                    raise PermissionError("move directory changed")

        verify_directories()
        if target.exists() or target.is_symlink():
            raise FileExistsError("move destination already exists")
        # GENERIC_READ | DELETE, FILE_SHARE_READ, OPEN_EXISTING, OPEN_REPARSE_POINT.
        handle = kernel.CreateFileW(str(path), 0x80010000, 1, None, 3, 0x00200000, None)
        if handle is None or handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            before = _identity(kernel, handle)
            if (
                _final_path(kernel, handle).parts != path.parts
                or before.volume != directories[0][2][0]
                or before.links != 1 or before.attributes & ~_ORDINARY_ATTRIBUTES
                or before.size > MAX_UPLOAD_BYTES
            ):
                raise PermissionError("move source is outside verified file scope")
            require_default_stream_only(kernel, handle)
            security = security_descriptor_sddl(handle)
            data = _read_prefix(kernel, handle, before.size)
            if len(data) != before.size or not secrets.compare_digest(
                hashlib.sha256(data).hexdigest(), expected_sha256,
            ):
                raise ValueError("source SHA-256 does not match")
            verify_directories()
            if (
                _identity(kernel, handle) != before
                or _final_path(kernel, handle).parts != path.parts
                or security_descriptor_sddl(handle) != security
            ):
                raise PermissionError("move source changed during verification")
            require_default_stream_only(kernel, handle)
            _rename_no_replace(kernel, handle, target)
            # A failure after the rename is an uncertain outcome. Never undo
            # automatically or overwrite a newly created source name.
            verify_directories()
            if (
                _identity(kernel, handle) != before
                or _final_path(kernel, handle).parts != target.parts
                or security_descriptor_sddl(handle) != security
            ):
                raise PermissionError("move outcome requires local review")
            require_default_stream_only(kernel, handle)
            return WindowsMoveResult(
                str(path), str(target), before.size, expected_sha256, before.volume,
                str(before.index), hashlib.sha256(security.encode()).hexdigest(),
            )
        finally:
            if not kernel.CloseHandle(handle):
                raise ctypes.WinError(ctypes.get_last_error())
