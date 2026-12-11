import hashlib
import os
from argparse import Namespace
from pathlib import Path

import pytest

from remote_mcp_commander import windows_recovery_cli as cli
from remote_mcp_commander.agent.windows_commit_intent import (
    CommitIntentStore,
    commit_binding_sha256,
)
from remote_mcp_commander.agent.windows_recovery_journal import (
    RecoveryJournal,
    RecoveryRecord,
    prepare_journaled_replacement,
)
from remote_mcp_commander.protocol import ReplacementCommitIntentRequest


def test_cli_rejects_invalid_ids_and_unattended_override() -> None:
    for args in (["inspect", "invalid"], ["commit", "a" * 32, "--yes"]):
        with pytest.raises(SystemExit):
            cli._parser().parse_args(args)


def test_confirmation_requires_interactive_terminal(monkeypatch, tmp_path: Path) -> None:
    record = RecoveryRecord(
        "a" * 32, str(tmp_path), str(tmp_path / "original"), "a" * 64,
        "b" * 64, 3, "c" * 64, 1, "123", "prepared",
    )
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    with pytest.raises(PermissionError, match="interactive"):
        cli._confirm("commit", record)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    with pytest.raises(PermissionError, match="confirmation"):
        cli._confirm("commit", record)
    monkeypatch.setattr("builtins.input", lambda _: "COMMIT " + record.transaction_id)
    cli._confirm("commit", record)


@pytest.mark.skipif(os.name != "nt", reason="Windows local review console")
def test_cli_review_then_commit_requires_intent(monkeypatch, tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    original = root / "original.txt"
    original.write_bytes(b"original")
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    record = prepare_journaled_replacement(
        journal, str(original), root,
        expected_sha256=hashlib.sha256(b"original").hexdigest(), data=b"replacement",
    )
    store = CommitIntentStore(journal)
    cli._dispatch(Namespace(action="inspect", transaction_id=record.transaction_id), store, [root])
    args = Namespace(action="commit", transaction_id=record.transaction_id)
    with pytest.raises(PermissionError, match="intent"):
        cli._dispatch(args, store, [root])
    store.record_approved_intent(
        ReplacementCommitIntentRequest(
            request_id="intent", transaction_id=record.transaction_id,
            binding_sha256=commit_binding_sha256(record), approved_intent=True,
        ),
        enabled=True,
    )
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    with pytest.raises(PermissionError, match="interactive"):
        cli._dispatch(args, store, [root])
    assert original.read_bytes() == b"original"
    assert not store.get(record.transaction_id).claimed
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "COMMIT " + record.transaction_id)
    cli._dispatch(args, store, [root])
    assert original.read_bytes() == b"replacement"
    assert record.backup.read_bytes() == b"original"
    assert journal.get(record.transaction_id).state == "replaced"


@pytest.mark.skipif(os.name != "nt", reason="Windows local review console")
def test_cli_restore_missing_original_only(monkeypatch, tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    original = root / "original.txt"
    original.write_bytes(b"original")
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    record = prepare_journaled_replacement(
        journal, str(original), root,
        expected_sha256=hashlib.sha256(b"original").hexdigest(), data=b"replacement",
    )
    store = CommitIntentStore(journal)
    journal.advance(record.transaction_id, "prepared", "replace_started")
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "ACKNOWLEDGE " + record.transaction_id)
    cli._dispatch(
        Namespace(action="acknowledge", transaction_id=record.transaction_id), store, [root],
    )
    args = Namespace(action="restore", transaction_id=record.transaction_id)
    with pytest.raises(PermissionError, match="missing"):
        cli._dispatch(args, store, [root])
    original.unlink()
    monkeypatch.setattr("builtins.input", lambda _: "RESTORE " + record.transaction_id)
    cli._dispatch(args, store, [root])
    assert original.read_bytes() == record.backup.read_bytes() == b"original"
    assert journal.get(record.transaction_id).state == "restored"
