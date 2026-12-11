import os
import time
from argparse import Namespace
from pathlib import Path

import pytest

from remote_mcp_commander import windows_recovery_cli as cli
from remote_mcp_commander.agent.capabilities import native_file_request_allowed
from remote_mcp_commander.agent.windows_batch_journal import DirectoryBatchJournal
from remote_mcp_commander.agent.windows_directory_intent import (
    DirectoryIntent,
    DirectoryIntentStore,
    execute_reviewed_directory_intent,
    record_directory_intent,
)
from remote_mcp_commander.agent.windows_directory_remote import plan_windows_directory
from remote_mcp_commander.agent.windows_recovery_journal import RecoveryJournal
from remote_mcp_commander.protocol import (
    WindowsDirectoryIntentRequest,
    WindowsDirectoryPlanRequest,
)


def test_intent_claim_is_durable_and_single_use(tmp_path: Path) -> None:
    database = tmp_path / "journal.sqlite"
    store = DirectoryIntentStore(RecoveryJournal(database))
    intent = DirectoryIntent(
        "a" * 32, "root", "mkdir", "root/one", None, "b" * 64, time.time() + 60, False,
    )
    store.insert(intent)
    store.claim(intent)
    reopened = DirectoryIntentStore(RecoveryJournal(database))
    assert reopened.get(intent.transaction_id).claimed
    with pytest.raises(PermissionError):
        reopened.claim(intent)


def test_intent_dispatch_never_allows_remote_execution() -> None:
    for family in ("windows", "linux", "darwin"):
        for enabled in (False, True):
            kwargs = dict(
                family=family, verified_read_enabled=True,
                directory_plan_enabled=True, directory_intent_enabled=enabled,
            )
            assert native_file_request_allowed(
                "directory_windows_intent_request", **kwargs,
            ) == (family == "windows" and enabled)
            assert not native_file_request_allowed("directory_windows_execute_request", **kwargs)


def test_disabled_intent_and_local_maintenance_fail_closed(tmp_path: Path) -> None:
    store = DirectoryIntentStore(RecoveryJournal(tmp_path / "journal.sqlite"))
    request = WindowsDirectoryIntentRequest(
        request_id="a" * 32, operation="mkdir", path="C:/target",
        plan_sha256="b" * 64, approved_intent=True,
    )
    assert record_directory_intent(request, roots=[], store=store).rejected
    assert store.list_records() == []
    with pytest.raises(PermissionError, match="maintenance"):
        execute_reviewed_directory_intent(
            store, request.request_id, [], confirmed_sha256=request.plan_sha256,
        )


@pytest.mark.skipif(os.name != "nt", reason="native Windows local directory intent")
@pytest.mark.parametrize("operation", ["mkdir", "copy"])
def test_intent_requires_fresh_plan_and_local_confirmation(
    monkeypatch, tmp_path: Path, operation: str,
) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "target"
    if operation == "copy":
        source = root / "source"
        source.mkdir()
        (source / "a.txt").write_bytes(b"original")
        path, destination = str(source), str(target)
    else:
        path, destination = str(target / "child"), None
    store = DirectoryIntentStore(RecoveryJournal(tmp_path / "journal.sqlite"))
    observation = plan_windows_directory(
        WindowsDirectoryPlanRequest(
            request_id="plan", operation=operation, path=path, destination=destination,
        ), roots=[root], enabled=True,
    )
    assert observation.plan_sha256
    request = WindowsDirectoryIntentRequest(
        request_id="a" * 32, operation=operation, path=path, destination=destination,
        plan_sha256=observation.plan_sha256,
    )
    assert record_directory_intent(request, roots=[root], store=store, enabled=True).rejected
    request = request.model_copy(update={"approved_intent": True})
    reply = record_directory_intent(request, roots=[root], store=store, enabled=True)
    assert reply.recorded and not target.exists()
    assert record_directory_intent(request, roots=[root], store=store, enabled=True).rejected
    args = Namespace(action="batch-execute", transaction_id=request.request_id)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    with pytest.raises(PermissionError, match="interactive"):
        cli._dispatch_directory_intent(args, store, [root])
    assert not store.get(request.request_id).claimed and not target.exists()
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "BATCH-EXECUTE " + request.request_id)
    cli._dispatch_directory_intent(args, store, [root])
    assert store.get(request.request_id).claimed and target.is_dir()
    batch = DirectoryBatchJournal(store.journal).get(request.request_id)
    assert batch.state == "completed" and batch.plan_sha256 == request.plan_sha256
    with pytest.raises(PermissionError, match="claimed"):
        cli._dispatch_directory_intent(args, store, [root])


@pytest.mark.skipif(os.name != "nt", reason="native Windows plan invalidation")
def test_intent_refuses_plan_changed_during_confirmation(monkeypatch, tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "one" / "two"
    store = DirectoryIntentStore(RecoveryJournal(tmp_path / "journal.sqlite"))
    observation = plan_windows_directory(
        WindowsDirectoryPlanRequest(request_id="plan", operation="mkdir", path=str(target)),
        roots=[root], enabled=True,
    )
    request = WindowsDirectoryIntentRequest(
        request_id="a" * 32, operation="mkdir", path=str(target),
        plan_sha256=observation.plan_sha256, approved_intent=True,
    )
    assert record_directory_intent(request, roots=[root], store=store, enabled=True).recorded
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)

    def change(_):
        target.parent.mkdir()
        return "BATCH-EXECUTE " + request.request_id

    monkeypatch.setattr("builtins.input", change)
    with pytest.raises(PermissionError, match="changed"):
        cli._dispatch_directory_intent(
            Namespace(action="batch-execute", transaction_id=request.request_id), store, [root],
        )
    assert not target.exists() and not store.get(request.request_id).claimed
