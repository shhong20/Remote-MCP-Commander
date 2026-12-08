"""Local create-only Windows directory management."""
from __future__ import annotations

import ctypes
import hashlib
import stat
from contextlib import ExitStack
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_file_handles import (
    _final_path,
    _identity,
    _kernel32,
    _open_handle,
)
from remote_mcp_commander.agent.windows_paths import (
    parse_local_windows_path,
    resolve_existing_windows_path,
)
from remote_mcp_commander.agent.windows_security_metadata import security_descriptor_sddl


@dataclass(frozen=True)
class DirectoryCreation:
    path: str
    volume: int
    file_index: str
    security_sha256: str


def _validate_directory_target(raw: str):
    lexical = parse_local_windows_path(raw)
    if lexical == lexical.parent:
        raise PermissionError("cannot create a volume root")
    if any(part.casefold().startswith(".remote-mcp-") for part in lexical.parts[1:]):
        raise PermissionError("internal recovery and staging names are reserved")
    return lexical


def _create_new_directory(kernel, target: Path) -> None:
    create = kernel.CreateDirectoryW
    create.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]
    create.restype = wintypes.BOOL
    # NULL SECURITY_ATTRIBUTES: use Windows default inherited security.
    # CreateDirectoryW fails when the target already exists.
    if not create(str(target), None):
        raise ctypes.WinError(ctypes.get_last_error())


def create_verified_windows_directory(
    raw: str, root: Path, *, exclusive_maintenance: bool = False,
) -> DirectoryCreation:
    """Create one absent child of an existing verified directory.

    The operator must protect and externally quiesce the workspace. The
    path-based CreateDirectoryW call is not a handle-relative atomic sandbox.
    Parent handles are pinned; their identity and security are rechecked.
    The new directory uses OS default security, not a cloned parent ACL.
    A post-creation failure is uncertain; never remove or retry automatically.
    No remote handler, recursive parents, overwrite or deletion is provided.
    """
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    lexical = _validate_directory_target(raw)
    base = resolve_existing_windows_path(str(root))
    if (
        base == base.parent or not base.is_dir()
        or lexical.parts[:len(base.parts)] != base.parts
        or len(lexical.parts) <= len(base.parts)
    ):
        raise PermissionError("directory target is outside verified root")
    parent = resolve_existing_windows_path(str(lexical.parent))
    if not parent.is_dir() or parent.parts != lexical.parent.parts:
        raise PermissionError("parent must be an existing canonical directory")
    target = parent / lexical.name
    kernel = _kernel32()
    with ExitStack() as stack:
        directories = []
        volume = None
        for depth in range(len(base.parts), len(parent.parts) + 1):
            path = Path(*parent.parts[:depth])
            handle = stack.enter_context(_open_handle(
                kernel, path, directory=True, read_security=True,
            ))
            identity = _identity(kernel, handle)
            if volume is None:
                volume = identity.volume
            if (
                identity.volume != volume
                or not identity.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
                or _final_path(kernel, handle).parts != path.parts
            ):
                raise PermissionError("parent directory handle mismatch")
            key = identity.volume, identity.index, identity.attributes
            directories.append((path, handle, key, security_descriptor_sddl(handle)))

        def verify_parents() -> None:
            for path, handle, key, security in directories:
                current = _identity(kernel, handle)
                if (
                    (current.volume, current.index, current.attributes) != key
                    or _final_path(kernel, handle).parts != path.parts
                    or security_descriptor_sddl(handle) != security
                ):
                    raise PermissionError("parent directory changed")

        verify_parents()
        if target.exists() or target.is_symlink():
            raise FileExistsError("directory destination already exists")
        _create_new_directory(kernel, target)
        # Do not delete an object by name if post-verification fails.
        with _open_handle(kernel, target, directory=True, read_security=True) as handle:
            identity = _identity(kernel, handle)
            security = security_descriptor_sddl(handle)
            verify_parents()
            if (
                identity.volume != volume
                or not identity.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
                or _final_path(kernel, handle).parts != target.parts
                or _identity(kernel, handle) != identity
                or security_descriptor_sddl(handle) != security
            ):
                raise PermissionError("directory creation outcome requires local review")
            return DirectoryCreation(
                str(target), identity.volume, str(identity.index),
                hashlib.sha256(security.encode()).hexdigest(),
            )
