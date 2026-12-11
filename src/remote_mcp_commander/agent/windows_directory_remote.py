"""Read-only Windows directory planning; never dispatch a mutation."""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict
from pathlib import Path

from remote_mcp_commander.agent.file_ops import resolve_windows_read_root
from remote_mcp_commander.agent.windows_directory_batch import (
    DirectoryPathPlan,
    TreeCopyPlan,
    plan_directory_path,
    plan_tree_copy,
)
from remote_mcp_commander.protocol import WindowsDirectoryPlanRequest, WindowsDirectoryPlanResult


def resolve_directory_plan(
    operation: str, path: str, destination: str | None, roots: list[Path],
) -> tuple[Path, DirectoryPathPlan | TreeCopyPlan]:
    root = resolve_windows_read_root(path, roots)
    if operation == "mkdir" and destination is None:
        return root, plan_directory_path(path, root)
    if operation != "copy" or destination is None:
        raise ValueError("invalid directory plan operation")
    destination_root = resolve_windows_read_root(destination, roots)
    if destination_root.parts != root.parts:
        raise PermissionError("cross-root copy is not supported")
    return root, plan_tree_copy(path, destination, root)


def directory_plan_digest(operation: str, plan: DirectoryPathPlan | TreeCopyPlan) -> str:
    encoded = json.dumps(
        {"version": 1, "operation": operation, "plan": asdict(plan)},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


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
        _, plan = resolve_directory_plan(
            request.operation, request.path, request.destination, roots,
        )
        if isinstance(plan, DirectoryPathPlan):
            directories = len(plan.missing)
            files = total = 0
        else:
            directories = sum(item.kind == "directory" for item in plan.entries)
            files = sum(item.kind == "file" for item in plan.entries)
            total = plan.total_bytes
        return WindowsDirectoryPlanResult(
            **fields, plan_sha256=directory_plan_digest(request.operation, plan),
            directory_count=directories, file_count=files, total_bytes=total,
        )
    except (OSError, ValueError):
        # Do not disclose internal paths, descriptors, or file digests.
        return WindowsDirectoryPlanResult(
            **fields, rejected=True, error="directory plan rejected",
        )
