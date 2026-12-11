import hashlib
import os
import sqlite3
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_recovery_journal
from remote_mcp_commander.agent.windows_recovery_journal import (
    RecoveryJournal,
    RecoveryRecord,
    inspect_transaction,
    prepare_journaled_replacement,
)


def test_journal_reopen_and_compare_state(tmp_path: Path) -> None:
    db = tmp_path / "recovery.sqlite"
    record = RecoveryRecord(
        "a" * 32, str(tmp_path), str(tmp_path / "original"), "a" * 64,
        "b" * 64, 3, "c" * 64, 1, "123", "planned",
    )
    journal = RecoveryJournal(db)
    journal.plan(record)
    reopened = RecoveryJournal(db)
    assert reopened.get(record.transaction_id) == record
    with pytest.raises(sqlite3.IntegrityError):
        reopened.plan(record)
    reopened.advance(record.transaction_id, "planned", "backup_ready")
    with pytest.raises(ValueError, match="state changed"):
        journal.advance(record.transaction_id, "planned", "aborted")
    with pytest.raises(ValueError, match="transition"):
        journal.advance(record.transaction_id, "backup_ready", "planned")
    journal.advance(record.transaction_id, "backup_ready", "prepared")
    assert RecoveryJournal(db).pending()[0].state == "prepared"


@pytest.mark.skipif(os.name != "nt", reason="Windows recovery artifacts")
def test_journaled_preparation_preserves_original(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    original = root / "original.txt"
    original.write_bytes(b"original")
    digest = hashlib.sha256(b"original").hexdigest()
    journal = RecoveryJournal(tmp_path / "recovery.sqlite")
    record = prepare_journaled_replacement(
        journal, str(original), root, expected_sha256=digest, data=b"replacement",
    )
    assert record.state == "prepared"
    reopened = RecoveryJournal(journal.database)
    record = reopened.get(record.transaction_id)
    assert inspect_transaction(record, root).disposition == "ready_for_operator_review"
    assert original.read_bytes() == record.backup.read_bytes() == b"original"
    assert record.candidate.read_bytes() == b"replacement"
    original.write_bytes(b"external change")
    inspection = inspect_transaction(record, root)
    assert inspection.original == "changed"
    assert inspection.backup == "verified"
    assert inspection.disposition == "manual_review_required"
    assert original.read_bytes() == b"external change"


@pytest.mark.skipif(os.name != "nt", reason="Windows recovery artifacts")
def test_failure_after_backup_leaves_inspectable_journal(monkeypatch, tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    original = root / "original.txt"
    original.write_bytes(b"original")
    journal = RecoveryJournal(tmp_path / "recovery.sqlite")

    def interrupt(*args, **kwargs):
        raise RuntimeError("simulated interruption")

    monkeypatch.setattr(windows_recovery_journal, "WindowsReplacementPreparation", interrupt)
    with pytest.raises(RuntimeError, match="interruption"):
        prepare_journaled_replacement(
            journal, str(original), root,
            expected_sha256=hashlib.sha256(b"original").hexdigest(), data=b"replacement",
        )
    record = RecoveryJournal(journal.database).pending()[0]
    assert record.state == "backup_ready"
    inspection = inspect_transaction(record, root)
    assert inspection.original == inspection.backup == "verified"
    assert inspection.candidate == "missing"
    assert inspection.disposition == "manual_review_required"
    assert original.read_bytes() == b"original"
