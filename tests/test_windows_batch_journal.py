import os
import subprocess
import sys
from pathlib import Path

import pytest

from remote_mcp_commander.agent.windows_batch_journal import (
    DirectoryBatchJournal,
    inspect_directory_batch,
    run_journaled_batch,
)
from remote_mcp_commander.agent.windows_directory_batch import (
    DirectoryPathPlan,
    plan_directory_path,
    plan_tree_copy,
)
from remote_mcp_commander.agent.windows_recovery_journal import RecoveryJournal

_CRASH = """
import os
import sys
from pathlib import Path
from remote_mcp_commander.agent import windows_directory_batch as engine
from remote_mcp_commander.agent.windows_batch_journal import (
    DirectoryBatchJournal, run_journaled_batch,
)
from remote_mcp_commander.agent.windows_recovery_journal import RecoveryJournal

store = DirectoryBatchJournal(RecoveryJournal(Path(sys.argv[1])))
root = Path(sys.argv[2])
operation, point = sys.argv[3:]
if operation == "mkdir":
    plan = engine.plan_directory_path(str(root / "one" / "two"), root)
    real = engine.create_verified_windows_directory
    def interrupt(*args, **kwargs):
        if str(args[0]).endswith("two"):
            if point == "after":
                real(*args, **kwargs)
            os._exit(77)
        return real(*args, **kwargs)
    engine.create_verified_windows_directory = interrupt
else:
    plan = engine.plan_tree_copy(str(root / "source"), str(root / "target"), root)
    real = engine.copy_verified_windows_file
    def interrupt(*args, **kwargs):
        if point == "after":
            real(*args, **kwargs)
        os._exit(77)
    engine.copy_verified_windows_file = interrupt
run_journaled_batch(store, plan, root, exclusive_maintenance=True)
"""


def test_batch_store_requires_ordered_write_ahead_and_reopens(tmp_path: Path) -> None:
    database = tmp_path / "journal.sqlite"
    store = DirectoryBatchJournal(RecoveryJournal(database))
    plan = DirectoryPathPlan("root", "root/one/two", (), ("root/one", "root/one/two"))
    record = store.begin(plan)
    with pytest.raises(ValueError):
        store.complete(record.transaction_id)
    with pytest.raises(ValueError):
        store.start_step(record.transaction_id, 1, "root/one/two", "directory")
    with pytest.raises(ValueError):
        store.start_step(record.transaction_id, 0, "wrong", "directory")
    store.start_step(record.transaction_id, 0, "root/one", "directory")
    with pytest.raises(ValueError):
        store.start_step(record.transaction_id, 0, "root/one", "directory")
    store.record_step(record.transaction_id, 0, "{}")
    reopened = DirectoryBatchJournal(RecoveryJournal(database))
    assert reopened.get(record.transaction_id) == record
    assert [s.state for s in reopened.steps(record.transaction_id)] == ["recorded", "pending"]
    with pytest.raises(ValueError):
        reopened.record_step(record.transaction_id, 1, "{}")
    reopened.start_step(record.transaction_id, 1, "root/one/two", "directory")
    reopened.record_step(record.transaction_id, 1, "{}")
    reopened.complete(record.transaction_id)
    assert reopened.get(record.transaction_id).state == "completed"
    with pytest.raises(ValueError):
        reopened.complete(record.transaction_id)


def test_batch_requires_local_maintenance(tmp_path: Path) -> None:
    store = DirectoryBatchJournal(RecoveryJournal(tmp_path / "journal.sqlite"))
    with pytest.raises(PermissionError, match="maintenance"):
        run_journaled_batch(store, None, tmp_path)
    assert store.list_records() == []


@pytest.mark.skipif(os.name != "nt", reason="Windows native journal")
@pytest.mark.parametrize("operation", ["mkdir", "copy"])
def test_batch_completion_records_verified_outputs(tmp_path: Path, operation: str) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    store = DirectoryBatchJournal(RecoveryJournal(tmp_path / "journal.sqlite"))
    if operation == "mkdir":
        plan = plan_directory_path(str(root / "one" / "two"), root)
    else:
        source = root / "source"
        source.mkdir()
        (source / "a.txt").write_bytes(b"original")
        plan = plan_tree_copy(str(source), str(root / "target"), root)
    record = run_journaled_batch(store, plan, root, exclusive_maintenance=True)
    assert record.state == "completed"
    observed_record, observations = inspect_directory_batch(store, record.transaction_id, root)
    assert observed_record == record
    assert len(observations) == 2
    assert all(item.observed == "verified" for item in observations)
    if operation == "copy":
        (root / "target" / "a.txt").write_bytes(b"changed")
        _, observations = inspect_directory_batch(store, record.transaction_id, root)
        assert observations[-1].observed == "changed"
        assert (root / "source" / "a.txt").read_bytes() == b"original"


@pytest.mark.skipif(os.name != "nt", reason="Windows real process interruption")
@pytest.mark.parametrize("operation", ["mkdir", "copy"])
@pytest.mark.parametrize("point", ["before", "after"])
def test_interrupted_batch_preserves_evidence(tmp_path: Path, operation: str, point: str) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    if operation == "copy":
        source = root / "source"
        source.mkdir()
        (source / "a.txt").write_bytes(b"original")
    database = tmp_path / "journal.sqlite"
    result = subprocess.run(
        [sys.executable, "-c", _CRASH, str(database), str(root), operation, point],
        capture_output=True, timeout=30, close_fds=True, check=False,
    )
    assert result.returncode == 77, result.stderr.decode(errors="replace")
    reopened = DirectoryBatchJournal(RecoveryJournal(database))
    record, = reopened.list_records()
    observed_record, observations = inspect_directory_batch(
        reopened, record.transaction_id, root,
    )
    assert observed_record.state == "running"
    assert [step.recorded_state for step in observations] == ["recorded", "started"]
    assert observations[0].observed == "verified"
    assert observations[1].observed == (
        "missing" if point == "before" else "unrecorded_present"
    )
    if operation == "copy":
        assert (root / "source" / "a.txt").read_bytes() == b"original"
    assert reopened.get(record.transaction_id) == record
