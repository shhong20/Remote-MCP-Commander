"""Local operator-owned journal for non-destructive replacement preparation."""
from __future__ import annotations

import hashlib
import re
import secrets
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_file_handles import (
    _read_prefix,
    open_verified_file,
)
from remote_mcp_commander.agent.windows_paths import resolve_existing_windows_path
from remote_mcp_commander.agent.windows_recovery import create_verified_recovery_copy
from remote_mcp_commander.agent.windows_replacement import WindowsReplacementPreparation
from remote_mcp_commander.agent.windows_security_metadata import (
    require_default_stream_only,
    security_descriptor_sddl,
)

_MAX_BYTES = 16 * 1048576
_CHUNK = 262144
_STATES = {
    "planned", "backup_ready", "prepared", "aborted", "review_required",
    "replace_started", "replaced", "restore_started", "restored", "restore_review_required",
}
_NEXT = {
    "planned": {"backup_ready", "aborted", "review_required"},
    "backup_ready": {"prepared", "aborted", "review_required"},
    "prepared": {"replace_started"},
    "replace_started": {"replaced", "review_required"},
    "replaced": set(),
    "aborted": set(),
    "review_required": {"restore_started"},
    "restore_started": {"restored", "restore_review_required"},
    "restored": set(),
    "restore_review_required": set(),
}


@dataclass(frozen=True)
class RecoveryRecord:
    transaction_id: str
    root: str
    original: str
    original_sha256: str
    candidate_sha256: str
    candidate_size: int
    security_sha256: str
    volume: int
    file_index: str
    state: str

    @property
    def backup(self) -> Path:
        return Path(self.original).parent / (
            ".remote-mcp-recovery-" + self.transaction_id + ".backup"
        )

    @property
    def candidate(self) -> Path:
        return Path(self.original).parent / (
            ".remote-mcp-replacement-" + self.transaction_id + ".candidate"
        )


@dataclass(frozen=True)
class RecoveryInspection:
    recorded_state: str
    original: str
    backup: str
    candidate: str
    disposition: str


class RecoveryJournal:
    """SQLite journal in a preconfigured, trusted local directory.

    No caller-supplied remote database path, restore or mutation capability.
    SQLite commit durability depends on the OS, storage and directory protection.
    """

    def __init__(self, database: Path) -> None:
        if not database.is_absolute() or not database.parent.is_dir():
            raise ValueError("journal requires an existing local operator directory")
        self.database = database
        with closing(self._connect()) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS recovery (
                    transaction_id TEXT PRIMARY KEY,
                    root TEXT NOT NULL,
                    original TEXT NOT NULL,
                    original_sha256 TEXT NOT NULL,
                    candidate_sha256 TEXT NOT NULL,
                    candidate_size INTEGER NOT NULL,
                    security_sha256 TEXT NOT NULL,
                    volume INTEGER NOT NULL,
                    file_index TEXT NOT NULL,
                    state TEXT NOT NULL
                )
            """)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA synchronous=FULL")
        return db

    @staticmethod
    def _validate(record: RecoveryRecord) -> None:
        if not re.fullmatch(r"[0-9a-f]{32}", record.transaction_id):
            raise ValueError("invalid recovery transaction ID")
        if record.state not in _STATES or not 0 <= record.candidate_size <= _MAX_BYTES:
            raise ValueError("invalid recovery state or size")
        for digest in (
            record.original_sha256, record.candidate_sha256, record.security_sha256,
        ):
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("invalid recovery digest")

    def plan(self, record: RecoveryRecord) -> None:
        self._validate(record)
        if record.state != "planned":
            raise ValueError("new transaction must be planned")
        with closing(self._connect()) as db, db:
            db.execute(
                "INSERT INTO recovery VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record.transaction_id, record.root, record.original,
                    record.original_sha256, record.candidate_sha256, record.candidate_size,
                    record.security_sha256, record.volume, record.file_index, record.state,
                ),
            )

    def get(self, transaction_id: str) -> RecoveryRecord:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT * FROM recovery WHERE transaction_id = ?", (transaction_id,),
            ).fetchone()
        if row is None:
            raise KeyError("recovery transaction not found")
        record = RecoveryRecord(**dict(row))
        self._validate(record)
        return record

    def advance(self, transaction_id: str, expected: str, target: str) -> None:
        if target not in _NEXT.get(expected, set()):
            raise ValueError("invalid recovery transition")
        with closing(self._connect()) as db, db:
            result = db.execute(
                "UPDATE recovery SET state = ? WHERE transaction_id = ? AND state = ?",
                (target, transaction_id, expected),
            )
            if result.rowcount != 1:
                raise ValueError("recovery state changed")

    def pending(self, *, limit: int = 100) -> list[RecoveryRecord]:
        if not 1 <= limit <= 1000:
            raise ValueError("invalid recovery listing limit")
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT * FROM recovery WHERE state != 'aborted' "
                "ORDER BY transaction_id LIMIT ?", (limit,),
            ).fetchall()
        records = [RecoveryRecord(**dict(row)) for row in rows]
        for record in records:
            self._validate(record)
        return records


def _snapshot_metadata(raw: str, root: Path):
    with open_verified_file(
        raw, root, allow_root_metadata_changes=True,
    ) as (kernel, handle, path, identity, revalidate):
        if identity.size > _MAX_BYTES:
            raise ValueError("file exceeds recovery limit")
        require_default_stream_only(kernel, handle)
        security = security_descriptor_sddl(handle)
        digest = hashlib.sha256()
        remaining = identity.size
        while remaining:
            block = _read_prefix(kernel, handle, min(remaining, _CHUNK))
            if not block:
                raise OSError("incomplete recovery read")
            digest.update(block)
            remaining -= len(block)
        revalidate()
        if security_descriptor_sddl(handle) != security:
            raise PermissionError("file security changed")
        return path, identity, digest.hexdigest(), hashlib.sha256(security.encode()).hexdigest()


def prepare_journaled_replacement(
    journal: RecoveryJournal, raw: str, root: Path, *, expected_sha256: str, data: bytes,
) -> RecoveryRecord:
    """Persist intent before creating the separate backup and candidate."""
    if len(data) > _MAX_BYTES:
        raise ValueError("candidate exceeds recovery limit")
    canonical_root = resolve_existing_windows_path(str(root))
    path, identity, digest, security = _snapshot_metadata(raw, canonical_root)
    if not secrets.compare_digest(digest, expected_sha256):
        raise ValueError("original SHA-256 does not match")
    record = RecoveryRecord(
        secrets.token_hex(16), str(canonical_root), str(path), digest,
        hashlib.sha256(data).hexdigest(), len(data), security,
        identity.volume, str(identity.index), "planned",
    )
    journal.plan(record)
    # On any exception or process termination the last committed phase remains.
    # Do not automatically delete or restore an artifact from the journal.
    backup = create_verified_recovery_copy(
        str(path), canonical_root, expected_sha256=digest,
        transaction_id=record.transaction_id,
    )
    if backup.backup_path != str(record.backup) or backup.security_sha256 != security:
        raise PermissionError("recovery backup does not match planned security or path")
    journal.advance(record.transaction_id, "planned", "backup_ready")
    with WindowsReplacementPreparation(
        str(path), canonical_root, expected_sha256=digest,
        size=len(data), sha256=record.candidate_sha256,
        transaction_id=record.transaction_id,
    ) as preparation:
        for offset in range(0, len(data), _CHUNK):
            preparation.write(offset, data[offset:offset + _CHUNK])
        candidate = preparation.finish()
    if (
        candidate.candidate_path != str(record.candidate)
        or candidate.original_identity != identity
    ):
        raise PermissionError("replacement original identity changed")
    inspection = inspect_transaction(record, canonical_root)
    if inspection.disposition != "ready_for_operator_review":
        raise PermissionError("replacement artifacts require operator review")
    journal.advance(record.transaction_id, "backup_ready", "prepared")
    return journal.get(record.transaction_id)


def inspect_transaction(record: RecoveryRecord, configured_root: Path) -> RecoveryInspection:
    """Read-only classification. Journal data never authorizes a restore."""
    RecoveryJournal._validate(record)
    root = resolve_existing_windows_path(str(configured_root))
    if str(root) != record.root:
        raise PermissionError("recovery record root differs from configured root")

    def check(path: Path, digest: str, *, original: bool = False) -> str:
        try:
            _, identity, actual, security = _snapshot_metadata(str(path), root)
            if actual != digest or security != record.security_sha256:
                return "changed"
            if original and (
                identity.volume != record.volume or str(identity.index) != record.file_index
            ):
                return "changed"
            if path == record.candidate and identity.size != record.candidate_size:
                return "changed"
            return "verified"
        except FileNotFoundError:
            return "missing"
        except (OSError, ValueError, RuntimeError):
            return "unavailable"

    original = check(Path(record.original), record.original_sha256, original=True)
    backup = check(record.backup, record.original_sha256)
    candidate = check(record.candidate, record.candidate_sha256)
    if original == backup == candidate == "verified":
        disposition = "ready_for_operator_review"
    elif original == "verified" and backup == candidate == "missing":
        disposition = "no_published_artifacts"
    else:
        disposition = "manual_review_required"
    return RecoveryInspection(record.state, original, backup, candidate, disposition)
