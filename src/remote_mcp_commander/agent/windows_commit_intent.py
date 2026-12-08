"""Isolated durable commit intent and local-only execution boundary."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_recovery_journal import (
    RecoveryJournal,
    RecoveryRecord,
)
from remote_mcp_commander.agent.windows_replace_commit import (
    ReplacementInspection,
    _classify,
    _require_root,
    commit_local_replacement,
    inspect_replacement,
)
from remote_mcp_commander.protocol import ReplacementCommitIntentRequest

_INTENT_TTL_S = 300


def commit_binding_sha256(record: RecoveryRecord) -> str:
    """Bind all immutable fields, including transaction, root and original identity."""
    canonical = json.dumps(
        [
            "windows-replacement-commit-v1", record.transaction_id, record.root,
            record.original, record.original_sha256, record.candidate_sha256,
            record.candidate_size, record.security_sha256, record.volume, record.file_index,
        ],
        ensure_ascii=True, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass(frozen=True)
class CommitIntent:
    transaction_id: str
    binding_sha256: str
    expires_at: float
    claimed: bool


class CommitIntentStore:
    """Operator-protected journal; an intent cannot itself execute a mutation."""

    def __init__(self, journal: RecoveryJournal) -> None:
        self.journal = journal
        with closing(journal._connect()) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS replacement_commit_intent (
                    transaction_id TEXT PRIMARY KEY,
                    binding_sha256 TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    claimed INTEGER NOT NULL CHECK (claimed IN (0, 1))
                )
            """)

    def record_approved_intent(
        self, request: ReplacementCommitIntentRequest, *, enabled: bool = False,
    ) -> CommitIntent:
        """Only a trusted approved request may stage intent; never execute it here."""
        if not enabled or not request.approved_intent:
            raise PermissionError("commit intent is not enabled or approved")
        record = self.journal.get(request.transaction_id)
        if record.state != "prepared" or not secrets.compare_digest(
            commit_binding_sha256(record), request.binding_sha256,
        ):
            raise PermissionError("commit intent does not match prepared record")
        expires = time.time() + _INTENT_TTL_S
        with closing(self.journal._connect()) as db, db:
            # Never overwrite, rearm or extend an existing intent. An expired or
            # failed claim needs a separately prepared transaction.
            db.execute(
                "INSERT INTO replacement_commit_intent VALUES (?, ?, ?, 0)",
                (record.transaction_id, request.binding_sha256, expires),
            )
        return CommitIntent(record.transaction_id, request.binding_sha256, expires, False)

    def get(self, transaction_id: str) -> CommitIntent | None:
        with closing(self.journal._connect()) as db:
            row = db.execute(
                "SELECT * FROM replacement_commit_intent WHERE transaction_id = ?",
                (transaction_id,),
            ).fetchone()
        if row is None:
            return None
        return CommitIntent(
            row["transaction_id"], row["binding_sha256"],
            row["expires_at"], bool(row["claimed"]),
        )

    def claim(self, record: RecoveryRecord, *, confirmed_binding: str) -> None:
        """Atomically consume one unexpired intent, even if later execution fails."""
        if record.state != "prepared" or not secrets.compare_digest(
            commit_binding_sha256(record), confirmed_binding,
        ):
            raise PermissionError("local confirmation does not match prepared record")
        with closing(self.journal._connect()) as db, db:
            result = db.execute(
                "UPDATE replacement_commit_intent SET claimed = 1 "
                "WHERE transaction_id = ? AND binding_sha256 = ? AND claimed = 0 "
                "AND expires_at > ?",
                (record.transaction_id, confirmed_binding, time.time()),
            )
            if result.rowcount != 1:
                raise PermissionError("commit intent missing, expired or already claimed")


def execute_reviewed_commit(
    store: CommitIntentStore,
    transaction_id: str,
    configured_root: Path,
    *,
    confirmed_binding: str,
    exclusive_maintenance: bool = False,
) -> ReplacementInspection:
    """Local operator entry point only, never invoked by an Agent request.

    The maintenance flag asserts externally enforced quiescence; it does not
    create an OS-wide lock. Claim is durable and single-use. No automatic
    retry is allowed, including failure before the native rename starts.
    """
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    if os.name != "nt":
        raise OSError("Windows replacement unavailable")
    record = store.journal.get(transaction_id)
    if record.state != "prepared" or not secrets.compare_digest(
        commit_binding_sha256(record), confirmed_binding,
    ):
        raise PermissionError("local confirmation does not match prepared record")
    root = _require_root(record, configured_root)
    if _classify(Path(record.original), record, root, check_original=True) != "original":
        raise PermissionError("original changed before local commit")
    if inspect_replacement(record, root) != ReplacementInspection(
        "original", "original", "replacement", "missing",
    ):
        raise PermissionError("replacement artifacts changed before local commit")
    store.claim(record, confirmed_binding=confirmed_binding)
    return commit_local_replacement(
        store.journal, transaction_id, root,
        exclusive_maintenance=True, expected_record=record,
    )
