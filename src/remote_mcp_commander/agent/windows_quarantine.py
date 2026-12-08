"""Local reversible logical deletion; no remote handler or permanent delete."""
from __future__ import annotations

import os
import re
import secrets
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_copy import (
    _ORDINARY_ATTRIBUTES,
    _validate_copy_paths,
)
from remote_mcp_commander.agent.windows_move import _move_verified_windows_file
from remote_mcp_commander.agent.windows_paths import resolve_existing_windows_path
from remote_mcp_commander.agent.windows_recovery_journal import (
    RecoveryJournal,
    _snapshot_metadata,
)

_STATES = {
    "quarantine_started", "quarantined", "restore_started", "restored",
    "review_required", "original_preserved",
}
_TRANSITIONS = {
    "quarantine_started": {"quarantined", "review_required", "original_preserved"},
    "quarantined": {"restore_started"},
    "restore_started": {"restored", "review_required", "quarantined"},
    "review_required": {"quarantined", "original_preserved"},
}


@dataclass(frozen=True)
class QuarantineRecord:
    transaction_id: str
    root: str
    original: str
    sha256: str
    security_sha256: str
    volume: int
    file_index: str
    size: int
    state: str

    @property
    def quarantined_path(self) -> Path:
        return Path(self.original).parent / (
            ".remote-mcp-quarantine-" + self.transaction_id + ".file"
        )

    @property
    def snapshot(self) -> tuple[int, str, int, str]:
        return self.volume, self.file_index, self.size, self.security_sha256


@dataclass(frozen=True)
class QuarantineInspection:
    recorded_state: str
    original: str
    quarantined: str


class QuarantineJournal:
    """Independent table in the protected operator-owned recovery database."""

    def __init__(self, journal: RecoveryJournal) -> None:
        self.journal = journal
        with closing(journal._connect()) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS file_quarantine (
                    transaction_id TEXT PRIMARY KEY,
                    root TEXT NOT NULL,
                    original TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    security_sha256 TEXT NOT NULL,
                    volume INTEGER NOT NULL,
                    file_index TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    state TEXT NOT NULL
                )
            """)

    @staticmethod
    def _validate(record: QuarantineRecord) -> None:
        if (
            not re.fullmatch(r"[0-9a-f]{32}", record.transaction_id)
            or record.state not in _STATES
            or not 0 <= record.size <= 16 * 1048576
            or not re.fullmatch(r"[0-9a-f]{64}", record.sha256)
            or not re.fullmatch(r"[0-9a-f]{64}", record.security_sha256)
        ):
            raise ValueError("invalid quarantine record")

    def plan(self, record: QuarantineRecord) -> None:
        self._validate(record)
        if record.state != "quarantine_started":
            raise ValueError("new quarantine must record intent first")
        with closing(self.journal._connect()) as db, db:
            db.execute(
                "INSERT INTO file_quarantine VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record.transaction_id, record.root, record.original, record.sha256,
                    record.security_sha256, record.volume, record.file_index,
                    record.size, record.state,
                ),
            )

    def get(self, transaction_id: str) -> QuarantineRecord:
        if not re.fullmatch(r"[0-9a-f]{32}", transaction_id):
            raise ValueError("invalid quarantine transaction ID")
        with closing(self.journal._connect()) as db:
            row = db.execute(
                "SELECT * FROM file_quarantine WHERE transaction_id = ?", (transaction_id,),
            ).fetchone()
        if row is None:
            raise KeyError("quarantine transaction not found")
        record = QuarantineRecord(**dict(row))
        self._validate(record)
        return record

    def list_records(self, *, limit: int = 100) -> list[QuarantineRecord]:
        if not 1 <= limit <= 1000:
            raise ValueError("invalid quarantine listing limit")
        with closing(self.journal._connect()) as db:
            rows = db.execute(
                "SELECT * FROM file_quarantine ORDER BY transaction_id LIMIT ?", (limit,),
            ).fetchall()
        records = [QuarantineRecord(**dict(row)) for row in rows]
        for record in records:
            self._validate(record)
        return records

    def advance(self, transaction_id: str, expected: str, target: str) -> None:
        if target not in _TRANSITIONS.get(expected, set()):
            raise ValueError("invalid quarantine transition")
        with closing(self.journal._connect()) as db, db:
            result = db.execute(
                "UPDATE file_quarantine SET state = ? WHERE transaction_id = ? AND state = ?",
                (target, transaction_id, expected),
            )
            if result.rowcount != 1:
                raise ValueError("quarantine state changed")


def _root(record: QuarantineRecord, configured_root: Path) -> Path:
    base = resolve_existing_windows_path(str(configured_root))
    if str(base) != record.root or base == base.parent or not base.is_dir():
        raise PermissionError("quarantine root does not match configured directory")
    original = Path(record.original)
    if original.parts[:len(base.parts)] != base.parts or original == base:
        raise PermissionError("quarantine record is outside configured root")
    return base


def _classify(path: Path, root: Path, record: QuarantineRecord) -> str:
    try:
        _, identity, digest, security = _snapshot_metadata(str(path), root)
        actual = identity.volume, str(identity.index), identity.size, security
        if (
            actual != record.snapshot or digest != record.sha256
            or identity.attributes & ~_ORDINARY_ATTRIBUTES
        ):
            return "changed"
        return "verified"
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError, RuntimeError):
        return "unavailable"


def inspect_quarantine(
    store: QuarantineJournal, transaction_id: str, configured_root: Path,
) -> QuarantineInspection:
    record = store.get(transaction_id)
    root = _root(record, configured_root)
    return QuarantineInspection(
        record.state, _classify(Path(record.original), root, record),
        _classify(record.quarantined_path, root, record),
    )


def quarantine_file(
    store: QuarantineJournal, source: str, root: Path, *, expected_sha256: str,
    exclusive_maintenance: bool = False,
) -> QuarantineRecord:
    """Preserve the original object under a reserved same-directory name."""
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    if os.name != "nt":
        raise OSError("Windows quarantine unavailable")
    # Public path validation forbids existing internal names before any reads.
    identifier = secrets.token_hex(16)
    _validate_copy_paths(
        source, str(Path(source).parent / ("quarantine-check-" + identifier)),
        expected_sha256,
    )
    base = resolve_existing_windows_path(str(root))
    path, identity, digest, security = _snapshot_metadata(source, base)
    if (
        not secrets.compare_digest(digest, expected_sha256)
        or identity.attributes & ~_ORDINARY_ATTRIBUTES
    ):
        raise PermissionError("quarantine source hash or attributes mismatch")
    record = QuarantineRecord(
        identifier, str(base), str(path), digest, security, identity.volume,
        str(identity.index), identity.size, "quarantine_started",
    )
    store.plan(record)
    try:
        _move_verified_windows_file(
            record.original, str(record.quarantined_path), base,
            expected_sha256=record.sha256, expected_snapshot=record.snapshot,
        )
        observed = inspect_quarantine(store, identifier, base)
        if observed != QuarantineInspection("quarantine_started", "missing", "verified"):
            raise PermissionError("quarantine outcome requires local review")
        store.advance(identifier, "quarantine_started", "quarantined")
    except BaseException:
        store.advance(identifier, "quarantine_started", "review_required")
        raise
    return store.get(identifier)


def restore_quarantined_file(
    store: QuarantineJournal, transaction_id: str, configured_root: Path,
    *, exclusive_maintenance: bool = False,
) -> QuarantineRecord:
    """Move the same verified object back only to a vacant original name."""
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    if os.name != "nt":
        raise OSError("Windows quarantine restoration unavailable")
    record = store.get(transaction_id)
    root = _root(record, configured_root)
    if record.state != "quarantined":
        raise PermissionError("transaction is not in a confirmed quarantined state")
    if inspect_quarantine(store, transaction_id, root) != QuarantineInspection(
        "quarantined", "missing", "verified",
    ):
        raise PermissionError("original must be missing and quarantined object verified")
    store.advance(transaction_id, "quarantined", "restore_started")
    try:
        _move_verified_windows_file(
            str(record.quarantined_path), record.original, root,
            expected_sha256=record.sha256, expected_snapshot=record.snapshot,
        )
        observed = inspect_quarantine(store, transaction_id, root)
        if observed != QuarantineInspection("restore_started", "verified", "missing"):
            raise PermissionError("restore outcome requires local review")
        store.advance(transaction_id, "restore_started", "restored")
    except BaseException:
        store.advance(transaction_id, "restore_started", "review_required")
        raise
    return store.get(transaction_id)


def reconciliation_target(report: QuarantineInspection) -> str | None:
    """Suggest a recorded location, never infer permission to rename."""
    if report.recorded_state not in {
        "quarantine_started", "restore_started", "review_required",
    }:
        return None
    if (report.original, report.quarantined) == ("missing", "verified"):
        return "quarantined"
    if (report.original, report.quarantined) == ("verified", "missing"):
        if report.recorded_state == "restore_started":
            return "restored"
        return "original_preserved"
    return None


def reconcile_quarantine(
    store: QuarantineJournal, transaction_id: str, configured_root: Path,
    *, expected_report: QuarantineInspection, confirmed_state: str,
    exclusive_maintenance: bool = False,
) -> QuarantineRecord:
    """Local, journal-only acknowledgment after external worker quiescence.

    Both the reviewed observation and the operator-selected state must match
    a fresh inspection. No rename, deletion or automatic retry occurs.
    """
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    if os.name != "nt":
        raise OSError("Windows quarantine reconciliation unavailable")
    record = store.get(transaction_id)
    report = inspect_quarantine(store, transaction_id, configured_root)
    target = reconciliation_target(report)
    if (
        report != expected_report or target is None or confirmed_state != target
        or record.state != report.recorded_state or store.get(transaction_id) != record
    ):
        raise PermissionError("quarantine evidence changed or requires manual investigation")
    store.advance(transaction_id, record.state, target)
    return store.get(transaction_id)
