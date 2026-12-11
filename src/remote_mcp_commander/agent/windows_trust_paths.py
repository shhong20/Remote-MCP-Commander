"""Isolated Windows package/trust-tree metadata preflight.

This is not cryptographic verification or authorization to install. The
operator must protect all ancestors outside the inspected roots.
"""
from __future__ import annotations

import os
import stat
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_credential_acl import (
    current_user_sid,
    require_private_sddl,
)
from remote_mcp_commander.agent.windows_file_handles import (
    _final_path,
    _identity,
    _kernel32,
    _open_handle,
)
from remote_mcp_commander.agent.windows_paths import resolve_existing_windows_path
from remote_mcp_commander.agent.windows_security_metadata import (
    require_default_stream_only,
    security_descriptor_sddl,
)

_MAX_ENTRIES = 512
_MAX_DEPTH = 4


@dataclass(frozen=True)
class TrustTreeSummary:
    directories: int
    files: int


def _disjoint_roots(roots: tuple[Path, ...]) -> None:
    # Deny overlaps even on a case-sensitive NTFS directory. This is an
    # intentionally conservative policy, not a pathname identity check.
    keys = [tuple(part.casefold() for part in root.parts) for root in roots]
    for index, key in enumerate(keys):
        for other in keys[index + 1:]:
            if key[:len(other)] == other or other[:len(key)] == key:
                raise PermissionError("trust input roots must be disjoint")


def _members(path: Path) -> tuple[str, ...]:
    names = []
    with os.scandir(path) as iterator:
        for entry in iterator:
            names.append(entry.name)
            if len(names) > _MAX_ENTRIES:
                raise PermissionError("trust tree entry limit exceeded")
    if len({name.casefold() for name in names}) != len(names):
        raise PermissionError("ambiguous trust tree names")
    return tuple(sorted(names))


@contextmanager
def verified_trust_inputs(
    package: Path, runtime: Path, package_keys: Path, runtime_keys: Path,
):
    """Pin and verify four disjoint existing trees until the caller exits.

    Every object requires the current user's protected explicit DACL. Files
    have non-write/non-delete sharing, one link, and only the default stream.
    Directories have non-delete sharing. Recheck identity, ACL and membership
    before successful exit. Same-user/privileged concurrency is not isolated.
    External ancestors, interpreter and cryptographic verification are
    separate gates. No file content, secret, or ACL text is returned.
    """
    roots = tuple(
        resolve_existing_windows_path(str(path))
        for path in (package, runtime, package_keys, runtime_keys)
    )
    if any(root == root.parent for root in roots):
        raise PermissionError("volume root is not a trust input")
    _disjoint_roots(roots)
    sid = current_user_sid()
    kernel = _kernel32()
    records = []
    directories = 0
    files = 0
    with ExitStack() as stack:
        def visit(path: Path, root: Path, depth: int, *, directory: bool) -> None:
            nonlocal directories, files
            if depth > _MAX_DEPTH or len(records) >= _MAX_ENTRIES:
                raise PermissionError("trust tree bounds exceeded")
            resolved = resolve_existing_windows_path(str(path))
            if resolved.parts != path.parts or resolved.parts[:len(root.parts)] != root.parts:
                raise PermissionError("trust tree path mismatch")
            handle = stack.enter_context(
                _open_handle(kernel, path, directory=directory, read_security=True)
            )
            info = _identity(kernel, handle)
            if (
                bool(info.attributes & stat.FILE_ATTRIBUTE_DIRECTORY) != directory
                or _final_path(kernel, handle).parts != path.parts
                or (not directory and info.links != 1)
            ):
                raise PermissionError("trust tree object identity rejected")
            security = security_descriptor_sddl(handle)
            require_private_sddl(security, sid)
            if not directory:
                require_default_stream_only(kernel, handle)
            names = _members(path) if directory else None
            records.append((path, handle, info, security, names))
            if directory:
                directories += 1
                for name in names:
                    child = path / name
                    metadata = child.lstat()
                    if (
                        stat.S_ISLNK(metadata.st_mode)
                        or metadata.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                        or not (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode))
                    ):
                        raise PermissionError("unsupported trust tree object")
                    visit(child, root, depth + 1, directory=stat.S_ISDIR(metadata.st_mode))
            else:
                files += 1

        for root in roots:
            visit(root, root, 0, directory=True)
        yield TrustTreeSummary(directories, files)
        for path, handle, original, security, names in records:
            if (
                _identity(kernel, handle) != original
                or _final_path(kernel, handle).parts != path.parts
                or security_descriptor_sddl(handle) != security
                or (names is not None and _members(path) != names)
            ):
                raise PermissionError("trust tree changed during inspection")
            if names is None:
                require_default_stream_only(kernel, handle)


def inspect_trust_inputs(
    package: Path, runtime: Path, package_keys: Path, runtime_keys: Path,
) -> TrustTreeSummary:
    with verified_trust_inputs(package, runtime, package_keys, runtime_keys) as result:
        return result
