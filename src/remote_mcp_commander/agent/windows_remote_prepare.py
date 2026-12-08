"""Approved preparation only; never remotely commit or restore."""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
import secrets
import sqlite3
from pathlib import Path

from remote_mcp_commander.agent.file_ops import resolve_windows_read_root
from remote_mcp_commander.agent.windows_commit_intent import (
    CommitIntentStore,
    commit_binding_sha256,
)
from remote_mcp_commander.agent.windows_paths import (
    parse_local_windows_path,
    resolve_existing_windows_path,
)
from remote_mcp_commander.agent.windows_recovery_journal import (
    RecoveryJournal,
    prepare_journaled_replacement,
)
from remote_mcp_commander.agent.windows_replace_commit import (
    ReplacementInspection,
    _classify,
    inspect_replacement,
)
from remote_mcp_commander.protocol import (
    ReplacementCommitIntentRequest,
    ReplacementCommitIntentResult,
    ReplacementPrepareRequest,
    ReplacementPrepareResult,
    ReplacementStatusRequest,
    ReplacementStatusResult,
)


def configured_recovery_journal_path(raw: str, roots: list[Path]) -> Path | None:
    """Require a preexisting protected local journal, disjoint from exposed roots."""
    if os.name != "nt" or not raw or not roots:
        return None
    try:
        lexical = parse_local_windows_path(raw)
        database = resolve_existing_windows_path(str(lexical))
        if not database.is_file():
            return None
        for root in roots:
            base = resolve_existing_windows_path(str(root))
            if database.is_relative_to(base):
                return None
        return database
    except (OSError, ValueError):
        return None


def prepare_approved_replacement(
    request: ReplacementPrepareRequest,
    *,
    roots: list[Path],
    journal: RecoveryJournal | None,
    enabled: bool = False,
) -> ReplacementPrepareResult:
    """Create a journaled candidate without changing the original file.

    The marker is meaningful only from the trusted authenticated Gateway.
    The dispatcher must independently enforce personal mode, protected
    roots and a locally configured journal. Never invoke the commit engine.
    """
    def reject(message: str) -> ReplacementPrepareResult:
        return ReplacementPrepareResult(
            request_id=request.request_id, rejected=True, error=message,
        )

    if not enabled or not request.approved_prepare or journal is None:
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


def inspect_approved_replacement(
    request: ReplacementStatusRequest,
    *,
    roots: list[Path],
    journal: RecoveryJournal | None,
    enabled: bool = False,
) -> ReplacementStatusResult:
    """Read-only inspection scoped to the currently configured roots.

    A status snapshot never authorizes commit and is not a consistent
    multi-file transaction. Do not return arbitrary paths or ACL contents.
    """
    def reject() -> ReplacementStatusResult:
        return ReplacementStatusResult(
            request_id=request.request_id, transaction_id=request.transaction_id,
            rejected=True, error="replacement status unavailable",
        )

    if not enabled or journal is None or os.name != "nt":
        return reject()
    try:
        record = journal.get(request.transaction_id)
        # Match the originally selected root against CURRENT exported roots,
        # even if a prepared record survives a policy or configuration change.
        root = next(
            (
                base for item in roots
                if str(base := resolve_existing_windows_path(str(item))) == record.root
            ),
            None,
        )
        if root is None:
            return reject()
        observed = inspect_replacement(record, root)
        identity_matches = (
            _classify(Path(record.original), record, root, check_original=True) == "original"
            if observed.original == "original" else None
        )
        # A local concurrent state transition makes the snapshot stale.
        if journal.get(request.transaction_id) != record:
            return reject()
        ready = (
            record.state == "prepared" and identity_matches is True
            and observed == ReplacementInspection("original", "original", "replacement", "missing")
        )
        return ReplacementStatusResult(
            request_id=request.request_id, transaction_id=record.transaction_id,
            state=record.state, original=observed.original, recovery=observed.recovery,
            candidate=observed.candidate, native_backup=observed.native_backup,
            original_identity_matches=identity_matches, expected_sha256=record.original_sha256,
            sha256=record.candidate_sha256, candidate_size=record.candidate_size,
            ready_for_review=ready,
            commit_binding_sha256=commit_binding_sha256(record) if ready else None,
        )
    except (KeyError, OSError, ValueError, RuntimeError, sqlite3.Error):
        return reject()


def record_remote_commit_intent(
    request: ReplacementCommitIntentRequest,
    *,
    roots: list[Path],
    store: CommitIntentStore | None,
    enabled: bool = False,
) -> ReplacementCommitIntentResult:
    """Persist a separately approved intent; never execute local commit."""
    def reject() -> ReplacementCommitIntentResult:
        return ReplacementCommitIntentResult(
            request_id=request.request_id, transaction_id=request.transaction_id,
            rejected=True, error="commit intent rejected; inspect local journal",
        )

    if not enabled or store is None or not request.approved_intent or os.name != "nt":
        return reject()
    try:
        status = inspect_approved_replacement(
            ReplacementStatusRequest(
                request_id=request.request_id, transaction_id=request.transaction_id,
            ),
            roots=roots, journal=store.journal, enabled=True,
        )
        if not status.ready_for_review or status.commit_binding_sha256 is None:
            return reject()
        if not secrets.compare_digest(status.commit_binding_sha256, request.binding_sha256):
            return reject()
        intent = store.record_approved_intent(request, enabled=True)
        return ReplacementCommitIntentResult(
            request_id=request.request_id, transaction_id=request.transaction_id,
            binding_sha256=intent.binding_sha256, expires_at=intent.expires_at, recorded=True,
        )
    except (KeyError, OSError, ValueError, RuntimeError, sqlite3.Error):
        return reject()
