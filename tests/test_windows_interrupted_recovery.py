import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

from remote_mcp_commander.agent.windows_interrupted_recovery import (
    acknowledge_interruption,
    inspect_interrupted,
)
from remote_mcp_commander.agent.windows_recovery_journal import (
    RecoveryJournal,
    prepare_journaled_replacement,
)
from remote_mcp_commander.agent.windows_restore import restore_missing_original

_CRASH_AFTER_RENAME = """
import os
import sys
from pathlib import Path
from remote_mcp_commander.agent import windows_replace_commit as engine
from remote_mcp_commander.agent.windows_recovery_journal import RecoveryJournal

journal = RecoveryJournal(Path(sys.argv[1]))
transaction = sys.argv[2]
root = Path(sys.argv[3])
stop_after = int(sys.argv[4])
real = engine._rename_no_replace
count = 0

def interrupt(kernel, handle, target):
    global count
    real(kernel, handle, target)
    count += 1
    if count == stop_after:
        os._exit(77)

engine._rename_no_replace = interrupt
engine.commit_local_replacement(
    journal, transaction, root, exclusive_maintenance=True,
)
"""


def test_acknowledgment_requires_maintenance(tmp_path: Path) -> None:
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    with pytest.raises(PermissionError, match="maintenance"):
        acknowledge_interruption(journal, "a" * 32, tmp_path)


@pytest.mark.skipif(os.name != "nt", reason="Windows real process interruption")
@pytest.mark.parametrize("stop_after", [1, 2])
def test_reopen_after_abrupt_process_exit(tmp_path: Path, stop_after: int) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    original = root / "한글.txt"
    original.write_bytes(b"original")
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    record = prepare_journaled_replacement(
        journal, str(original), root,
        expected_sha256=hashlib.sha256(b"original").hexdigest(), data=b"replacement",
    )
    result = subprocess.run(
        [
            sys.executable, "-c", _CRASH_AFTER_RENAME, str(journal.database),
            record.transaction_id, str(root), str(stop_after),
        ],
        capture_output=True, timeout=30, close_fds=True, check=False,
    )
    assert result.returncode == 77, result.stderr.decode(errors="replace")
    reopened = RecoveryJournal(journal.database)
    report = inspect_interrupted(reopened, record.transaction_id, root)
    assert report.recorded_state == "replace_started"
    assert report.artifacts.recovery == report.artifacts.native_backup == "original"
    if stop_after == 1:
        assert report.artifacts.original == "missing"
        assert report.artifacts.candidate == "replacement"
        assert report.recommendation == "review_create_only_restore"
    else:
        assert report.artifacts.original == "replacement"
        assert report.artifacts.candidate == "missing"
        assert report.recommendation == "review_completed_replacement"
    reviewed = acknowledge_interruption(
        reopened, record.transaction_id, root, exclusive_maintenance=True,
    )
    assert reviewed.recorded_state == "review_required"
    assert reviewed.artifacts == report.artifacts
    if stop_after == 1:
        restore_missing_original(
            reopened, record.transaction_id, root, exclusive_maintenance=True,
        )
        assert original.read_bytes() == b"original"
        assert reopened.get(record.transaction_id).state == "restored"
    else:
        assert original.read_bytes() == b"replacement"
        with pytest.raises(PermissionError, match="missing"):
            restore_missing_original(
                reopened, record.transaction_id, root, exclusive_maintenance=True,
            )
    assert record.backup.read_bytes() == b"original"
