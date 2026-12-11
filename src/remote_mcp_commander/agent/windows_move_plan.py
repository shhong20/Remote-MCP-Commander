"""Read-only same-directory Windows rename preflight, not execution authority."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
from dataclasses import asdict
from pathlib import Path

from remote_mcp_commander.agent.file_ops import resolve_windows_read_root
from remote_mcp_commander.agent.windows_copy import _ORDINARY_ATTRIBUTES, _validate_copy_paths
from remote_mcp_commander.agent.windows_directory_handles import _verified_metadata_handle
from remote_mcp_commander.agent.windows_file_handles import _read_prefix, open_verified_file
from remote_mcp_commander.agent.windows_new_upload import MAX_UPLOAD_BYTES
from remote_mcp_commander.agent.windows_paths import parse_local_windows_path
from remote_mcp_commander.agent.windows_security_metadata import (
    require_default_stream_only,
    security_descriptor_sddl,
)
from remote_mcp_commander.protocol import WindowsFileMovePlanRequest, WindowsFileMovePlanResult


def _require_absent(target: Path) -> None:
    try:
        target.lstat()
    except FileNotFoundError:
        return
    raise FileExistsError("move destination already exists")


def plan_windows_file_move(
    request: WindowsFileMovePlanRequest, *, roots: list[Path], enabled: bool = False,
) -> WindowsFileMovePlanResult:
    fields = dict(
        request_id=request.request_id, source=request.source, destination=request.destination,
    )
    if not enabled or os.name != "nt" or not roots:
        return WindowsFileMovePlanResult(
            **fields, rejected=True, error="Windows file move planning unavailable",
        )
    try:
        _validate_copy_paths(request.source, request.destination, request.expected_sha256)
        src = parse_local_windows_path(request.source)
        dst = parse_local_windows_path(request.destination)
        if src.parent.parts != dst.parent.parts:
            raise PermissionError("only same-directory rename planning is supported")
        root = resolve_windows_read_root(request.source, roots)
        target_root = resolve_windows_read_root(request.destination, roots)
        if root.parts != target_root.parts:
            raise PermissionError("cross-root rename is unsupported")
        with _verified_metadata_handle(
            str(src.parent), [root], listing=False,
        ) as (_, _, parent, parent_identity):
            if parent.parts != src.parent.parts or not parent.is_dir():
                raise PermissionError("parent is not a canonical directory")
            target = parent / dst.name
            _require_absent(target)
            with open_verified_file(
                request.source, root,
            ) as (kernel, handle, source, identity, revalidate):
                if source.parts != src.parts or identity.volume != parent_identity.volume:
                    raise PermissionError("source identity mismatch")
                if identity.size > MAX_UPLOAD_BYTES or identity.attributes & ~_ORDINARY_ATTRIBUTES:
                    raise PermissionError("source exceeds ordinary file scope")
                require_default_stream_only(kernel, handle)
                security = security_descriptor_sddl(handle)
                data = _read_prefix(kernel, handle, identity.size)
                if len(data) != identity.size or not secrets.compare_digest(
                    hashlib.sha256(data).hexdigest(), request.expected_sha256,
                ):
                    raise ValueError("source SHA-256 mismatch")
                revalidate()
                require_default_stream_only(kernel, handle)
                if security_descriptor_sddl(handle) != security:
                    raise PermissionError("source security changed")
                _require_absent(target)
                plan = {
                    "version": 1, "operation": "same-directory-rename",
                    "root": str(root), "source": str(source), "destination": str(target),
                    "parent_identity": asdict(parent_identity),
                    "file_identity": asdict(identity),
                    "sha256": request.expected_sha256,
                    "security_sha256": hashlib.sha256(security.encode()).hexdigest(),
                }
        encoded = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
        return WindowsFileMovePlanResult(
            **fields, plan_sha256=hashlib.sha256(encoded).hexdigest(), size=identity.size,
        )
    except (OSError, ValueError):
        return WindowsFileMovePlanResult(**fields, rejected=True, error="move plan rejected")
