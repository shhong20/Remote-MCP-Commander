import os
from argparse import Namespace
from pathlib import Path

import pytest

from remote_mcp_commander import windows_recovery_cli as cli
from remote_mcp_commander.agent.windows_batch_journal import (
    BatchObservation,
    DirectoryBatchJournal,
    acknowledge_directory_batch,
    directory_batch_review,
)
from remote_mcp_commander.agent.windows_directory_batch import (
    DirectoryPathPlan,
    plan_directory_path,
)
from remote_mcp_commander.agent.windows_recovery_journal import RecoveryJournal


def test_review_receipt_closes_journal_atomically(tmp_path: Path) -> None:
    database = tmp_path / "journal.sqlite"
    store = DirectoryBatchJournal(RecoveryJournal(database))
    plan = DirectoryPathPlan("root", "root/one", (), ("root/one",))
    record = store.begin(plan)
    store.start_step(record.transaction_id, 0, "root/one", "directory")
    stale = store.steps(record.transaction_id)
    store.record_step(record.transaction_id, 0, "{}")
    with pytest.raises(PermissionError, match="changed"):
        store.acknowledge(record, stale, ())
    assert store.get_review(record.transaction_id) is None
    steps = store.steps(record.transaction_id)
    review = store.acknowledge(record, steps, (
        BatchObservation(0, "root/one", "directory", "recorded", "verified", "a" * 64),
    ))
    reopened = DirectoryBatchJournal(RecoveryJournal(database))
    assert reopened.get_review(record.transaction_id) == review
    assert reopened.get(record.transaction_id).state == "review_acknowledged"
    with pytest.raises(ValueError):
        reopened.complete(record.transaction_id)
    with pytest.raises(PermissionError):
        reopened.acknowledge(reopened.get(record.transaction_id), steps, ())


def test_review_blocks_unattended_or_late_step_recording(tmp_path: Path) -> None:
    store = DirectoryBatchJournal(RecoveryJournal(tmp_path / "journal.sqlite"))
    plan = DirectoryPathPlan("root", "root/one", (), ("root/one",))
    record = store.begin(plan)
    with pytest.raises(PermissionError, match="maintenance"):
        acknowledge_directory_batch(
            store, record.transaction_id, tmp_path, expected_review_sha256="a" * 64,
        )
    store.start_step(record.transaction_id, 0, "root/one", "directory")
    store.acknowledge(record, store.steps(record.transaction_id), (
        BatchObservation(0, "root/one", "directory", "started", "missing"),
    ))
    with pytest.raises(ValueError):
        store.record_step(record.transaction_id, 0, "{}")
    with pytest.raises(SystemExit):
        cli._parser().parse_args(["batch-acknowledge", record.transaction_id, "--yes"])


@pytest.mark.skipif(os.name != "nt", reason="Windows local batch review")
def test_batch_console_rejects_stale_review_and_preserves_files(
    monkeypatch, tmp_path: Path, capsys,
) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "one"
    store = DirectoryBatchJournal(RecoveryJournal(tmp_path / "journal.sqlite"))
    plan = plan_directory_path(str(target), root)
    record = store.begin(plan)
    identifier = record.transaction_id
    store.start_step(identifier, 0, str(target), "directory")
    args = Namespace(action="batch-acknowledge", transaction_id=identifier)
    cli._dispatch_batch(Namespace(action="batch-list", limit=100), store, [root])
    assert identifier in capsys.readouterr().out
    cli._dispatch_batch(
        Namespace(action="batch-inspect", transaction_id=identifier), store, [root],
    )
    assert "missing" in capsys.readouterr().out
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    with pytest.raises(PermissionError, match="interactive"):
        cli._dispatch_batch(args, store, [root])
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)

    def collide(_):
        target.mkdir()
        (target / "unrelated.txt").write_bytes(b"preserve")
        return "BATCH-ACKNOWLEDGE " + identifier

    monkeypatch.setattr("builtins.input", collide)
    with pytest.raises(PermissionError, match="evidence"):
        cli._dispatch_batch(args, store, [root])
    assert store.get(identifier).state == "running"
    assert store.get_review(identifier) is None
    _, _, observations, _ = directory_batch_review(store, identifier, root)
    assert observations[0].observed == "unrecorded_present"
    assert observations[0].evidence_sha256
    monkeypatch.setattr("builtins.input", lambda _: "BATCH-ACKNOWLEDGE " + identifier)
    cli._dispatch_batch(args, store, [root])
    assert store.get(identifier).state == "review_acknowledged"
    assert store.get_review(identifier) is not None
    assert (target / "unrelated.txt").read_bytes() == b"preserve"
    with pytest.raises(PermissionError):
        cli._dispatch_batch(args, store, [root])
