import hashlib
import os
import subprocess
import sys
from argparse import Namespace
from pathlib import Path

import pytest

from remote_mcp_commander import windows_recovery_cli as cli
from remote_mcp_commander.agent.windows_quarantine import (
    QuarantineInspection,
    QuarantineJournal,
    inspect_quarantine,
    quarantine_file,
    reconcile_quarantine,
    reconciliation_target,
    restore_quarantined_file,
)
from remote_mcp_commander.agent.windows_recovery_journal import RecoveryJournal

_CRASH = """
import hashlib
import os
import sys
from pathlib import Path
from remote_mcp_commander.agent import windows_quarantine as engine
from remote_mcp_commander.agent.windows_recovery_journal import RecoveryJournal

store = engine.QuarantineJournal(RecoveryJournal(Path(sys.argv[1])))
root = Path(sys.argv[2])
mode = sys.argv[3]
identifier = sys.argv[4]
real = engine._move_verified_windows_file

def interrupt(*args, **kwargs):
    if sys.argv[5] == "after":
        real(*args, **kwargs)
    os._exit(77)

engine._move_verified_windows_file = interrupt
if mode == "quarantine":
    engine.secrets.token_hex = lambda _: identifier
    engine.quarantine_file(
        store, str(root / "original.txt"), root,
        expected_sha256=hashlib.sha256(b"original").hexdigest(),
        exclusive_maintenance=True,
    )
else:
    engine.restore_quarantined_file(store, identifier, root, exclusive_maintenance=True)
"""


@pytest.mark.parametrize(
    ("state", "original", "quarantined", "target"),
    [
        ("quarantine_started", "verified", "missing", "original_preserved"),
        ("quarantine_started", "missing", "verified", "quarantined"),
        ("restore_started", "verified", "missing", "restored"),
        ("restore_started", "missing", "verified", "quarantined"),
        ("review_required", "verified", "missing", "original_preserved"),
        ("review_required", "missing", "verified", "quarantined"),
        ("review_required", "changed", "verified", None),
        ("review_required", "missing", "missing", None),
        ("quarantined", "missing", "verified", None),
    ],
)
def test_reconciliation_policy(state, original, quarantined, target) -> None:
    assert reconciliation_target(QuarantineInspection(state, original, quarantined)) == target


@pytest.mark.skipif(os.name != "nt", reason="Windows real process interruption")
@pytest.mark.parametrize("mode", ["quarantine", "restore"])
@pytest.mark.parametrize("point", ["before", "after"])
def test_reopen_after_abrupt_exit(tmp_path: Path, mode: str, point: str) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "original.txt"
    source.write_bytes(b"original")
    original_id = source.stat().st_ino
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    store = QuarantineJournal(journal)
    identifier = "e" * 32
    if mode == "restore":
        identifier = quarantine_file(
            store, str(source), root, expected_sha256=hashlib.sha256(b"original").hexdigest(),
            exclusive_maintenance=True,
        ).transaction_id
    result = subprocess.run(
        [sys.executable, "-c", _CRASH, str(journal.database), str(root), mode, identifier, point],
        capture_output=True, timeout=30, close_fds=True, check=False,
    )
    assert result.returncode == 77, result.stderr.decode(errors="replace")
    reopened = QuarantineJournal(RecoveryJournal(journal.database))
    report = inspect_quarantine(reopened, identifier, root)
    assert report.recorded_state == mode + "_started"
    target = reconciliation_target(report)
    assert target == {
        ("quarantine", "before"): "original_preserved",
        ("quarantine", "after"): "quarantined",
        ("restore", "before"): "quarantined",
        ("restore", "after"): "restored",
    }[(mode, point)]
    with pytest.raises(PermissionError, match="maintenance"):
        reconcile_quarantine(
            reopened, identifier, root, expected_report=report, confirmed_state=target,
        )
    with pytest.raises(PermissionError, match="evidence"):
        reconcile_quarantine(
            reopened, identifier, root, expected_report=report, confirmed_state="restored"
            if target != "restored" else "quarantined", exclusive_maintenance=True,
        )
    reconciled = reconcile_quarantine(
        reopened, identifier, root, expected_report=report,
        confirmed_state=target, exclusive_maintenance=True,
    )
    assert reconciled.state == target
    if target == "quarantined":
        assert not source.exists()
        assert reconciled.quarantined_path.stat().st_ino == original_id
        restore_quarantined_file(reopened, identifier, root, exclusive_maintenance=True)
    assert source.read_bytes() == b"original" and source.stat().st_ino == original_id


@pytest.mark.skipif(os.name != "nt", reason="Windows local quarantine console")
def test_cli_requires_review_and_refuses_stale_observation(monkeypatch, tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "original.txt"
    source.write_bytes(b"original")
    store = QuarantineJournal(RecoveryJournal(tmp_path / "journal.sqlite"))
    record = quarantine_file(
        store, str(source), root, expected_sha256=hashlib.sha256(b"original").hexdigest(),
        exclusive_maintenance=True,
    )
    store.advance(record.transaction_id, "quarantined", "restore_started")
    args = Namespace(action="quarantine-reconcile", transaction_id=record.transaction_id)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    with pytest.raises(PermissionError, match="interactive"):
        cli._dispatch_quarantine(args, store, [root])
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)

    def collide(_):
        source.write_bytes(b"new")
        return "RECONCILE-QUARANTINED " + record.transaction_id

    monkeypatch.setattr("builtins.input", collide)
    with pytest.raises(PermissionError, match="evidence"):
        cli._dispatch_quarantine(args, store, [root])
    assert source.read_bytes() == b"new"
    assert record.quarantined_path.read_bytes() == b"original"
    assert store.get(record.transaction_id).state == "restore_started"
    source.unlink()
    monkeypatch.setattr(
        "builtins.input", lambda _: "RECONCILE-QUARANTINED " + record.transaction_id,
    )
    cli._dispatch_quarantine(args, store, [root])
    monkeypatch.setattr(
        "builtins.input", lambda _: "QUARANTINE-RESTORE " + record.transaction_id,
    )
    cli._dispatch_quarantine(
        Namespace(action="quarantine-restore", transaction_id=record.transaction_id),
        store, [root],
    )
    assert source.read_bytes() == b"original"
