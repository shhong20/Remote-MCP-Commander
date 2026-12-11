import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_restore
from remote_mcp_commander.agent.windows_recovery_journal import (
    RecoveryJournal,
    prepare_journaled_replacement,
)
from remote_mcp_commander.agent.windows_restore import restore_missing_original


def test_restore_requires_local_maintenance(tmp_path: Path) -> None:
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    with pytest.raises(PermissionError, match="maintenance"):
        restore_missing_original(journal, "a" * 32, tmp_path)


def _review_required(tmp_path: Path):
    root = tmp_path / "workspace"
    root.mkdir()
    original = root / "한글.txt"
    original.write_bytes(b"original")
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    record = prepare_journaled_replacement(
        journal, str(original), root,
        expected_sha256=hashlib.sha256(b"original").hexdigest(), data=b"replacement",
    )
    journal.advance(record.transaction_id, "prepared", "replace_started")
    journal.advance(record.transaction_id, "replace_started", "review_required")
    return root, original, journal, record


@pytest.mark.skipif(os.name != "nt", reason="Windows local restore")
def test_restore_missing_original_retains_artifacts(tmp_path: Path) -> None:
    root, original, journal, record = _review_required(tmp_path)
    original.unlink()
    assert restore_missing_original(
        journal, record.transaction_id, root, exclusive_maintenance=True,
    ) == str(original)
    assert original.read_bytes() == record.backup.read_bytes() == b"original"
    assert record.candidate.read_bytes() == b"replacement"
    assert RecoveryJournal(journal.database).get(record.transaction_id).state == "restored"
    with pytest.raises(ValueError, match="review"):
        restore_missing_original(journal, record.transaction_id, root, exclusive_maintenance=True)


@pytest.mark.skipif(os.name != "nt", reason="Windows local restore")
def test_restore_refuses_existing_original_and_corrupt_backup(tmp_path: Path) -> None:
    root, original, journal, record = _review_required(tmp_path)
    original.write_bytes(b"external")
    with pytest.raises(PermissionError, match="missing"):
        restore_missing_original(journal, record.transaction_id, root, exclusive_maintenance=True)
    assert original.read_bytes() == b"external"
    original.unlink()
    record.backup.write_bytes(b"corrupt!")
    with pytest.raises(ValueError, match="content"):
        restore_missing_original(journal, record.transaction_id, root, exclusive_maintenance=True)
    assert not original.exists()
    assert journal.get(record.transaction_id).state == "review_required"


@pytest.mark.skipif(os.name != "nt", reason="Windows late target collision")
def test_restore_refuses_late_target(monkeypatch, tmp_path: Path) -> None:
    root, original, journal, record = _review_required(tmp_path)
    original.unlink()
    real = windows_restore.WindowsNewFileUpload

    class LateTarget(real):
        def finish(self):
            original.write_bytes(b"late arrival")
            return super().finish()

    monkeypatch.setattr(windows_restore, "WindowsNewFileUpload", LateTarget)
    with pytest.raises(OSError):
        restore_missing_original(journal, record.transaction_id, root, exclusive_maintenance=True)
    assert original.read_bytes() == b"late arrival"
    assert record.backup.read_bytes() == b"original"
    assert journal.get(record.transaction_id).state == "restore_review_required"
    assert not list(root.glob(".remote-mcp-stage-*"))
