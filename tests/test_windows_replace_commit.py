import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_replace_commit
from remote_mcp_commander.agent.windows_recovery_journal import (
    RecoveryJournal,
    prepare_journaled_replacement,
)
from remote_mcp_commander.agent.windows_replace_commit import (
    commit_local_replacement,
    inspect_replacement,
    native_backup_path,
)


def test_replacement_requires_explicit_maintenance(tmp_path: Path) -> None:
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    with pytest.raises(PermissionError, match="maintenance"):
        commit_local_replacement(journal, "a" * 32, tmp_path)


def _prepared(tmp_path: Path):
    root = tmp_path / "workspace"
    root.mkdir()
    original = root / "한글.txt"
    original.write_bytes(b"original")
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    record = prepare_journaled_replacement(
        journal, str(original), root,
        expected_sha256=hashlib.sha256(b"original").hexdigest(), data=b"replacement",
    )
    return root, original, journal, record


@pytest.mark.skipif(os.name != "nt", reason="Windows native replacement")
def test_local_replace_preserves_two_original_backups(tmp_path: Path) -> None:
    root, original, journal, record = _prepared(tmp_path)
    observed = commit_local_replacement(
        journal, record.transaction_id, root, exclusive_maintenance=True,
    )
    assert observed.original == "replacement"
    assert observed.recovery == observed.native_backup == "original"
    assert observed.candidate == "missing"
    assert original.read_bytes() == b"replacement"
    assert record.backup.read_bytes() == native_backup_path(record).read_bytes() == b"original"
    assert RecoveryJournal(journal.database).get(record.transaction_id).state == "replaced"
    with pytest.raises(ValueError, match="not prepared"):
        commit_local_replacement(journal, record.transaction_id, root, exclusive_maintenance=True)


@pytest.mark.skipif(os.name != "nt", reason="Windows native replacement")
def test_stale_original_blocks_native_replace(monkeypatch, tmp_path: Path) -> None:
    root, original, journal, record = _prepared(tmp_path)
    original.write_bytes(b"external change")

    def unexpected(*args):
        pytest.fail("native replace invoked for changed original")

    monkeypatch.setattr(windows_replace_commit, "_replace_native", unexpected)
    with pytest.raises(PermissionError, match="original"):
        commit_local_replacement(journal, record.transaction_id, root, exclusive_maintenance=True)
    assert original.read_bytes() == b"external change"
    assert record.backup.read_bytes() == b"original"
    assert journal.get(record.transaction_id).state == "prepared"


@pytest.mark.skipif(os.name != "nt", reason="Windows partial-failure simulation")
def test_partial_native_failure_keeps_recovery_artifacts(monkeypatch, tmp_path: Path) -> None:
    root, original, journal, record = _prepared(tmp_path)

    def partial_failure(target, candidate, backup):
        target.rename(backup)
        raise OSError("simulated partial replacement failure")

    monkeypatch.setattr(windows_replace_commit, "_replace_native", partial_failure)
    with pytest.raises(OSError, match="partial"):
        commit_local_replacement(journal, record.transaction_id, root, exclusive_maintenance=True)
    stored = RecoveryJournal(journal.database).get(record.transaction_id)
    assert stored.state == "review_required"
    observed = inspect_replacement(stored, root)
    assert observed.original == "missing"
    assert observed.recovery == observed.native_backup == "original"
    assert observed.candidate == "replacement"
    assert not original.exists()
