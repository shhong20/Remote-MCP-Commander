"""Read-only Windows directory planning; never dispatch a mutation."""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict
from pathlib import Path

from remote_mcp_commander.agent.file_ops import resolve_windows_read_root
from remote_mcp_commander.agent.windows_directory_batch import (
    plan_directory_path,
    plan_tree_copy,
)
from remote_mcp_commander.protocol import WindowsDirectoryPlanRequest, WindowsDirectoryPlanResult


def plan_windows_directory(
    request: WindowsDirectoryPlanRequest, *, roots: list[Path], enabled: bool = False,
) -> WindowsDirectoryPlanResult:
    fields = dict(
        request_id=request.request_id, operation=request.operation,
        path=request.path, destination=request.destination,
    )
    if not enabled or os.name != "nt" or not roots:
        return WindowsDirectoryPlanResult(
            **fields, rejected=True, error="Windows directory planning unavailable",
        )
    try:
        root = resolve_windows_read_root(request.path, roots)
        if request.operation == "mkdir":
            plan = plan_directory_path(request.path, root)
            directories = len(plan.missing)
            files = total = 0
        else:
            if request.destination is None:
                raise ValueError("copy destination required")
            destination_root = resolve_windows_read_root(request.destination, roots)
            if destination_root.parts != root.parts:
                raise PermissionError("cross-root copy is not supported")
            plan = plan_tree_copy(request.path, request.destination, root)
            directories = sum(item.kind == "directory" for item in plan.entries)
            files = sum(item.kind == "file" for item in plan.entries)
            total = plan.total_bytes
        # Domain-separated digest binds the complete native plan, not just
        # the counts. It is an observation, never an authorization token.
        encoded = json.dumps(
            {"version": 1, "operation": request.operation, "plan": asdict(plan)},
            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode("ascii")
        return WindowsDirectoryPlanResult(
            **fields, plan_sha256=hashlib.sha256(encoded).hexdigest(),
            directory_count=directories, file_count=files, total_bytes=total,
        )
    except (OSError, ValueError):
        # Do not disclose internal paths, descriptors, or file digests.
        return WindowsDirectoryPlanResult(
            **fields, rejected=True, error="directory plan rejected",
        )
