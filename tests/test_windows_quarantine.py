import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_quarantine
from remote_mcp_commander.agent.windows_quarantine import (
    QuarantineInspection,
    QuarantineJournal,
    QuarantineRecord,
    inspect_quarantine,
    quarantine_file,
    restore_quarantined_file,
)
from remote_mcp_commander.agent.windows_recovery_journal import RecoveryJournal


def test_quarantine_journal_reopens_and_requires_cas(tmp_path: Path) -> None:
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    store = QuarantineJournal(journal)
    record = QuarantineRecord(
        "a" * 32, str(tmp_path), str(tmp_path / "original"), "b" * 64,
        "c" * 64, 1, "123", 3, "quarantine_started",
    )
    store.plan(record)
    reopened = QuarantineJournal(RecoveryJournal(journal.database))
    assert reopened.get(record.transaction_id) == record
    reopened.advance(record.transaction_id, "quarantine_started", "quarantined")
    with pytest.raises(ValueError, match="changed"):
        store.advance(record.transaction_id, "quarantine_started", "quarantined")
    with pytest.raises(ValueError, match="transition"):
        store.advance(record.transaction_id, "quarantined", "restored")
    with pytest.raises(PermissionError, match="maintenance"):
        quarantine_file(store, "unused", tmp_path, expected_sha256="a" * 64)
    with pytest.raises(PermissionError, match="maintenance"):
        restore_quarantined_file(store, record.transaction_id, tmp_path)


def _fixture(tmp_path: Path):
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "원본.bin"
    source.write_bytes(b"original")
    store = QuarantineJournal(RecoveryJournal(tmp_path / "journal.sqlite"))
    return root, source, store


def _quarantine(root, source, store):
    return quarantine_file(
        store, str(source), root, expected_sha256=hashlib.sha256(b"original").hexdigest(),
        exclusive_maintenance=True,
    )


@pytest.mark.skipif(os.name != "nt", reason="Windows native quarantine")
def test_quarantine_restore_preserves_same_file_object(tmp_path: Path) -> None:
    root, source, store = _fixture(tmp_path)
    original_id = source.stat().st_ino
    record = _quarantine(root, source, store)
    assert not source.exists()
    assert record.quarantined_path.read_bytes() == b"original"
    assert record.quarantined_path.stat().st_ino == original_id
    reopened = QuarantineJournal(RecoveryJournal(store.journal.database))
    assert inspect_quarantine(reopened, record.transaction_id, root) == QuarantineInspection(
        "quarantined", "missing", "verified",
    )
    restored = restore_quarantined_file(
        reopened, record.transaction_id, root, exclusive_maintenance=True,
    )
    assert restored.state == "restored" and source.stat().st_ino == original_id
    assert source.read_bytes() == b"original" and not record.quarantined_path.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows native quarantine")
def test_restore_refuses_new_original_and_changed_quarantine(tmp_path: Path) -> None:
    root, source, store = _fixture(tmp_path)
    record = _quarantine(root, source, store)
    source.write_bytes(b"new")
    with pytest.raises(PermissionError, match="missing"):
        restore_quarantined_file(
            store, record.transaction_id, root, exclusive_maintenance=True,
        )
    assert source.read_bytes() == b"new"
    source.unlink()
    record.quarantined_path.write_bytes(b"changed")
    with pytest.raises(PermissionError, match="verified"):
        restore_quarantined_file(
            store, record.transaction_id, root, exclusive_maintenance=True,
        )
    assert not source.exists()
    assert record.quarantined_path.read_bytes() == b"changed"


@pytest.mark.skipif(os.name != "nt", reason="Windows native quarantine")
def test_quarantine_rejects_reserved_names_and_stale_hash(tmp_path: Path) -> None:
    root, source, store = _fixture(tmp_path)
    with pytest.raises(PermissionError, match="hash"):
        quarantine_file(
            store, str(source), root, expected_sha256="0" * 64, exclusive_maintenance=True,
        )
    record = _quarantine(root, source, store)
    with pytest.raises(PermissionError, match="reserved"):
        quarantine_file(
            store, str(record.quarantined_path), root,
            expected_sha256=record.sha256, exclusive_maintenance=True,
        )
    assert record.quarantined_path.read_bytes() == b"original"


@pytest.mark.skipif(os.name != "nt", reason="Windows uncertain quarantine")
def test_uncertain_rename_preserves_file_for_review(monkeypatch, tmp_path: Path) -> None:
    root, source, store = _fixture(tmp_path)
    real = windows_quarantine._move_verified_windows_file
    identifier = "e" * 32
    monkeypatch.setattr(windows_quarantine.secrets, "token_hex", lambda _: identifier)

    def uncertain(*args, **kwargs):
        real(*args, **kwargs)
        raise OSError("simulated post-rename failure")

    monkeypatch.setattr(windows_quarantine, "_move_verified_windows_file", uncertain)
    with pytest.raises(OSError, match="simulated"):
        _quarantine(root, source, store)
    assert inspect_quarantine(store, identifier, root) == QuarantineInspection(
        "review_required", "missing", "verified",
    )
    assert store.get(identifier).quarantined_path.read_bytes() == b"original"
    with pytest.raises(PermissionError, match="confirmed"):
        restore_quarantined_file(store, identifier, root, exclusive_maintenance=True)
