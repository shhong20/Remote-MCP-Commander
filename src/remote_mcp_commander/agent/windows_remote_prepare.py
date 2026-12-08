"""Isolated approved replacement preparation; not registered in remote dispatch."""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
import secrets
import sqlite3
from pathlib import Path

from remote_mcp_commander.agent.file_ops import resolve_windows_read_root
from remote_mcp_commander.agent.windows_recovery_journal import (
    RecoveryJournal,
    prepare_journaled_replacement,
)
from remote_mcp_commander.protocol import ReplacementPrepareRequest, ReplacementPrepareResult


def prepare_approved_replacement(
    request: ReplacementPrepareRequest,
    *,
    roots: list[Path],
    journal: RecoveryJournal,
    enabled: bool = False,
) -> ReplacementPrepareResult:
    """Create a journaled candidate without changing the original file.

    The marker is meaningful only from the trusted authenticated Gateway.
    A future dispatcher must independently enforce personal mode, protected
    roots and a locally configured journal. Never invoke the commit engine.
    """
    def reject(message: str) -> ReplacementPrepareResult:
        return ReplacementPrepareResult(
            request_id=request.request_id, rejected=True, error=message,
        )

    if not enabled or not request.approved_prepare:
        return reject("replacement preparation is not enabled or approved")
    if request.expected_sha256 == request.sha256:
        return reject("replacement content is unchanged")
    try:
        data = base64.b64decode(request.data_base64, validate=True)
    except (binascii.Error, ValueError):
        return reject("invalid replacement base64")
    if len(data) != request.size or not secrets.compare_digest(
        hashlib.sha256(data).hexdigest(), request.sha256,
    ):
        return reject("replacement content does not match approved size and SHA-256")
    if os.name != "nt":
        return reject("Windows replacement preparation unavailable")
    try:
        root = resolve_windows_read_root(request.path, roots)
        record = prepare_journaled_replacement(
            journal, request.path, root, expected_sha256=request.expected_sha256, data=data,
        )
        if record.state != "prepared":
            return reject("replacement preparation requires local review")
        return ReplacementPrepareResult(
            request_id=request.request_id, transaction_id=record.transaction_id, state="prepared",
        )
    except (OSError, ValueError, RuntimeError, sqlite3.Error):
        # Do not expose content, ACLs, or arbitrary local paths in errors.
        return reject("replacement preparation rejected; inspect local recovery journal")
