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
    allow_cross_directory: bool = False,
) -> WindowsMoveResult:
    """Rename a verified ordinary file without replacing the destination.

    Cross-directory moves require explicit opt-in, equal root-relative parent
    depth and matching owner/group/DACL for each corresponding directory.
    The caller must ensure a protected, externally quiesced workspace.
    No remote handler, overwrite, copy/delete fallback or rollback is provided.
    """
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    _validate_copy_paths(source, destination, expected_sha256)
    return _move_verified_windows_file(
        source, destination, root, expected_sha256=expected_sha256,
        allow_cross_directory=allow_cross_directory,
    )


def _move_verified_windows_file(
    source: str, destination: str, root: Path, *, expected_sha256: str,
    allow_cross_directory: bool = False,
    expected_snapshot: tuple[int, str, int, str] | None = None,
) -> WindowsMoveResult:
    """Internal rename engine. Caller owns path and maintenance authorization."""
    src = parse_local_windows_path(source)
    dst = parse_local_windows_path(destination)
    cross_directory = src.parent.parts != dst.parent.parts
    if cross_directory and not allow_cross_directory:
        raise PermissionError("move must remain in the same directory unless explicitly enabled")
    base = resolve_existing_windows_path(str(root))
    path = resolve_existing_windows_path(source)
    parent = resolve_existing_windows_path(str(path.parent))
    target_parent = resolve_existing_windows_path(str(dst.parent))
    if (
        base == base.parent or not base.is_dir()
        or parent.parts[:len(base.parts)] != base.parts
        or target_parent.parts[:len(base.parts)] != base.parts
        or target_parent.parts != dst.parent.parts
        or parent.parts != src.parent.parts
        or path.parts != src.parts
        or not parent.is_dir() or not target_parent.is_dir()
    ):
        raise PermissionError("move is outside verified root or path")
    if cross_directory and len(parent.parts) != len(target_parent.parts):
        raise PermissionError("cross-directory move requires matching parent depth")
    target = target_parent / dst.name
    kernel = _kernel32()
    with ExitStack() as stack:
        directories = {}
        root_volume = None
        for branch in (parent, target_parent):
            for depth in range(len(base.parts), len(branch.parts) + 1):
                key = branch.parts[:depth]
                if key in directories:
                    continue
                directory = Path(*key)
                handle = stack.enter_context(_open_handle(
                    kernel, directory, directory=True, read_security=cross_directory,
                ))
                identity = _identity(kernel, handle)
                if root_volume is None:
                    root_volume = identity.volume
                if (
                    not identity.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
                    or _final_path(kernel, handle).parts != directory.parts
                    or identity.volume != root_volume
                ):
                    raise PermissionError("move directory handle mismatch")
                security = security_descriptor_sddl(handle) if cross_directory else None
                directories[key] = (
                    directory, handle, (identity.volume, identity.index, identity.attributes),
                    security,
                )
        if cross_directory:
            for depth in range(len(base.parts), len(parent.parts) + 1):
                source_security = directories[parent.parts[:depth]][3]
                target_security = directories[target_parent.parts[:depth]][3]
                if source_security != target_security:
                    raise PermissionError("cross-directory security descriptors differ")

        def verify_directories() -> None:
            for directory, handle, expected, security in directories.values():
                current = _identity(kernel, handle)
                if (
                    (current.volume, current.index, current.attributes) != expected
                    or _final_path(kernel, handle).parts != directory.parts
                    or (security is not None and security_descriptor_sddl(handle) != security)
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
                or before.volume != root_volume
                or before.links != 1 or before.attributes & ~_ORDINARY_ATTRIBUTES
                or before.size > MAX_UPLOAD_BYTES
            ):
                raise PermissionError("move source is outside verified file scope")
            require_default_stream_only(kernel, handle)
            security = security_descriptor_sddl(handle)
            security_hash = hashlib.sha256(security.encode()).hexdigest()
            if expected_snapshot is not None and expected_snapshot != (
                before.volume, str(before.index), before.size, security_hash,
            ):
                raise PermissionError("move source differs from journaled identity or security")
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
