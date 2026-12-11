"""Durable one-use intent for locally reviewed Windows directory batches."""
from __future__ import annotations

import os
import re
import secrets
import sqlite3
import time
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_batch_journal import (
    BatchRecord,
    DirectoryBatchJournal,
    run_journaled_batch,
)
from remote_mcp_commander.agent.windows_directory_remote import (
    directory_plan_digest,
    resolve_directory_plan,
)
from remote_mcp_commander.agent.windows_recovery_journal import RecoveryJournal
from remote_mcp_commander.protocol import (
    WindowsDirectoryIntentRequest,
    WindowsDirectoryIntentResult,
)


@dataclass(frozen=True)
class DirectoryIntent:
    transaction_id: str
    root: str
    operation: str
    path: str
    destination: str | None
    plan_sha256: str
    expires_at: float
    claimed: bool


class DirectoryIntentStore:
    """Only trusted local journal writers may access this store."""

    def __init__(self, journal: RecoveryJournal) -> None:
        self.journal = journal
        with closing(journal._connect()) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS directory_execution_intent (
                    transaction_id TEXT PRIMARY KEY,
                    root TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    path TEXT NOT NULL,
                    destination TEXT,
                    plan_sha256 TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    claimed INTEGER NOT NULL CHECK (claimed IN (0, 1))
                )
            """)

    def insert(self, intent: DirectoryIntent) -> None:
        if intent.claimed or intent.expires_at <= time.time():
            raise PermissionError("fresh unclaimed intent required")
        with closing(self.journal._connect()) as db, db:
            db.execute(
                "INSERT INTO directory_execution_intent VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                tuple(asdict(intent).values()),
            )

    def get(self, identifier: str) -> DirectoryIntent:
        if not re.fullmatch(r"[0-9a-f]{32}", identifier):
            raise ValueError("invalid directory intent ID")
        with closing(self.journal._connect()) as db:
            row = db.execute(
                "SELECT * FROM directory_execution_intent WHERE transaction_id = ?",
                (identifier,),
            ).fetchone()
        if row is None:
            raise KeyError("directory intent not found")
        values = dict(row)
        values["claimed"] = bool(values["claimed"])
        return DirectoryIntent(**values)

    def list_records(self, *, limit: int = 100) -> list[DirectoryIntent]:
        if not 1 <= limit <= 1000:
            raise ValueError("invalid intent listing limit")
        with closing(self.journal._connect()) as db:
            rows = db.execute(
                "SELECT transaction_id FROM directory_execution_intent "
                "ORDER BY expires_at DESC, transaction_id LIMIT ?", (limit,),
            ).fetchall()
        return [self.get(row[0]) for row in rows]

    def claim(self, intent: DirectoryIntent) -> None:
        with closing(self.journal._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM directory_execution_intent WHERE transaction_id = ?",
                (intent.transaction_id,),
            ).fetchone()
            if row is None or dict(row) != asdict(intent) or intent.claimed:
                raise PermissionError("directory intent changed or already claimed")
            result = db.execute(
                "UPDATE directory_execution_intent SET claimed = 1 "
                "WHERE transaction_id = ? AND claimed = 0 AND expires_at > ?",
                (intent.transaction_id, time.time()),
            )
            if result.rowcount != 1:
                raise PermissionError("directory intent expired or already claimed")


def record_directory_intent(
    request: WindowsDirectoryIntentRequest, *, roots: list[Path],
    store: DirectoryIntentStore | None, enabled: bool = False,
) -> WindowsDirectoryIntentResult:
    """Remote handler records intent only. It never invokes a mutation engine."""
    def reject() -> WindowsDirectoryIntentResult:
        return WindowsDirectoryIntentResult(
            request_id=request.request_id, rejected=True,
            error="directory intent rejected; obtain a fresh plan or inspect local journal",
        )

    if not enabled or store is None or not request.approved_intent or os.name != "nt":
        return reject()
    try:
        if not re.fullmatch(r"[0-9a-f]{32}", request.request_id):
            return reject()
        root, plan = resolve_directory_plan(
            request.operation, request.path, request.destination, roots,
        )
        if not secrets.compare_digest(
            directory_plan_digest(request.operation, plan), request.plan_sha256,
        ):
            return reject()
        intent = DirectoryIntent(
            request.request_id, str(root), request.operation, request.path,
            request.destination, request.plan_sha256, time.time() + 300, False,
        )
        store.insert(intent)
        return WindowsDirectoryIntentResult(
            request_id=request.request_id, intent_id=intent.transaction_id,
            plan_sha256=intent.plan_sha256, expires_at=intent.expires_at, recorded=True,
        )
    except (OSError, ValueError, RuntimeError, sqlite3.Error):
        return reject()


def review_directory_intent(
    store: DirectoryIntentStore, identifier: str, roots: list[Path],
):
    intent = store.get(identifier)
    if intent.claimed or intent.expires_at <= time.time():
        raise PermissionError("directory intent expired or already claimed")
    root, plan = resolve_directory_plan(intent.operation, intent.path, intent.destination, roots)
    if str(root) != intent.root or not secrets.compare_digest(
        directory_plan_digest(intent.operation, plan), intent.plan_sha256,
    ):
        raise PermissionError("directory plan changed")
    return intent, root, plan


def execute_reviewed_directory_intent(
    store: DirectoryIntentStore, identifier: str, roots: list[Path], *,
    confirmed_sha256: str, exclusive_maintenance: bool = False,
) -> BatchRecord:
    """Local-only, one-shot claim then journaled create-only execution."""
    if not exclusive_maintenance or os.name != "nt":
        raise PermissionError("exclusive local Windows maintenance is required")
    intent, root, plan = review_directory_intent(store, identifier, roots)
    if not secrets.compare_digest(intent.plan_sha256, confirmed_sha256):
        raise PermissionError("local confirmation differs from approved plan")
    batch = DirectoryBatchJournal(store.journal)
    store.claim(intent)
    # A crash after claim but before journal creation leaves a consumed intent.
    return run_journaled_batch(
        batch, plan, root, exclusive_maintenance=True, transaction_id=identifier,
    )
