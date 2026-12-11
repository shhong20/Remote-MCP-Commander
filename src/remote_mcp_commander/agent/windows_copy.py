"""Verified local Windows single-file copy, never an overwrite."""
from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_file_handles import (
    _read_prefix,
    open_verified_file,
)
from remote_mcp_commander.agent.windows_new_upload import (
    CHUNK_BYTES,
    MAX_UPLOAD_BYTES,
    WindowsNewFileUpload,
)
from remote_mcp_commander.agent.windows_paths import parse_local_windows_path
from remote_mcp_commander.agent.windows_security_metadata import (
    require_default_stream_only,
    require_matching_security,
    security_descriptor_sddl,
)

_ORDINARY_ATTRIBUTES = 0x20 | 0x80


@dataclass(frozen=True)
class WindowsCopyResult:
    source: str
    destination: str
    size: int
    sha256: str
    security_sha256: str


def _validate_copy_paths(source: str, destination: str, expected_sha256: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("invalid expected source SHA-256")
    src = parse_local_windows_path(source)
    dst = parse_local_windows_path(destination)
    if src == dst:
        raise ValueError("source and destination must differ")
    if any(
        part.casefold().startswith(".remote-mcp-")
        for path in (src, dst)
        for part in path.parts[1:]
    ):
        raise PermissionError("internal recovery and staging names are reserved")


def copy_verified_windows_file(
    source: str, destination: str, root: Path, *, expected_sha256: str,
    expected_snapshot: tuple[int, str, int, str] | None = None,
) -> WindowsCopyResult:
    """Copy an ordinary single-link file within one protected configured root.

    Exact owner/group/DACL equality is required before staging any source data.
    No ACL cloning, named streams, special attributes, directory recursion,
    cross-root copies or overwrites. Timestamps and SACL are not preserved.
    The source remains open without write/delete sharing through publication.
    Protected roots are required; this is not a general filesystem sandbox.
    """
    _validate_copy_paths(source, destination, expected_sha256)
    with open_verified_file(
        source, root, allow_root_metadata_changes=True,
    ) as (kernel, handle, path, identity, revalidate):
        if identity.size > MAX_UPLOAD_BYTES:
            raise ValueError("source exceeds copy limit")
        if identity.attributes & ~_ORDINARY_ATTRIBUTES:
            raise PermissionError("special Windows file attributes are unsupported")
        require_default_stream_only(kernel, handle)
        security = security_descriptor_sddl(handle)
        snapshot = (
            identity.volume, str(identity.index), identity.size,
            hashlib.sha256(security.encode()).hexdigest(),
        )
        if expected_snapshot is not None and snapshot != expected_snapshot:
            raise PermissionError("copy source differs from planned identity or security")
        data = _read_prefix(kernel, handle, identity.size)
        revalidate()
        if len(data) != identity.size or not secrets.compare_digest(
            hashlib.sha256(data).hexdigest(), expected_sha256,
        ):
            raise ValueError("source SHA-256 does not match")
        with WindowsNewFileUpload(
            destination, root, size=identity.size, sha256=expected_sha256,
        ) as upload:
            require_matching_security(security, upload._handle)
            for offset in range(0, len(data), CHUNK_BYTES):
                upload.write(offset, data[offset:offset + CHUNK_BYTES])
            revalidate()
            require_default_stream_only(kernel, handle)
            if security_descriptor_sddl(handle) != security:
                raise PermissionError("source security changed")
            require_matching_security(security, upload._handle)
            upload.finish()
            published = str(upload.path)
        revalidate()
        return WindowsCopyResult(
            str(path), published, identity.size, expected_sha256,
            hashlib.sha256(security.encode()).hexdigest(),
        )
