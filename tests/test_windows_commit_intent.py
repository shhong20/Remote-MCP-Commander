import hashlib
import os
import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_commit_intent
from remote_mcp_commander.agent.capabilities import native_file_request_allowed
from remote_mcp_commander.agent.windows_commit_intent import (
    CommitIntentStore,
    commit_binding_sha256,
    execute_reviewed_commit,
)
from remote_mcp_commander.agent.windows_recovery_journal import (
    RecoveryJournal,
    RecoveryRecord,
    prepare_journaled_replacement,
)
from remote_mcp_commander.gateway.approvals import (
    ApprovalError,
    ApprovalStore,
    replacement_commit_approval_target,
)
from remote_mcp_commander.protocol import ReplacementCommitIntentRequest


def _record(tmp_path: Path):
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    planned = RecoveryRecord(
        "a" * 32, str(tmp_path), str(tmp_path / "original"), "a" * 64,
        "b" * 64, 3, "c" * 64, 1, "123", "planned",
    )
    journal.plan(planned)
    journal.advance(planned.transaction_id, "planned", "backup_ready")
    journal.advance(planned.transaction_id, "backup_ready", "prepared")
    return journal, journal.get(planned.transaction_id)


def _request(record: RecoveryRecord) -> ReplacementCommitIntentRequest:
    return ReplacementCommitIntentRequest(
        request_id="intent", transaction_id=record.transaction_id,
        binding_sha256=commit_binding_sha256(record), approved_intent=True,
    )


def test_commit_binding_covers_transaction_identity_and_content(tmp_path: Path) -> None:
    _, record = _record(tmp_path)
    digest = commit_binding_sha256(record)
    for field, value in (
        ("transaction_id", "d" * 32), ("root", "other root"), ("original", "other path"),
        ("original_sha256", "d" * 64), ("candidate_sha256", "d" * 64),
        ("candidate_size", 4), ("security_sha256", "d" * 64),
        ("volume", 2), ("file_index", "456"),
    ):
        assert commit_binding_sha256(replace(record, **{field: value})) != digest


def test_commit_intent_is_durable_and_single_use(tmp_path: Path) -> None:
    journal, record = _record(tmp_path)
    store = CommitIntentStore(journal)
    request = _request(record)
    with pytest.raises(PermissionError):
        store.record_approved_intent(request)
    with pytest.raises(PermissionError):
        store.record_approved_intent(
            request.model_copy(update={"approved_intent": False}), enabled=True,
        )
    with pytest.raises(PermissionError):
        store.record_approved_intent(
            request.model_copy(update={"binding_sha256": "0" * 64}), enabled=True,
        )
    store.record_approved_intent(request, enabled=True)
    reopened = CommitIntentStore(RecoveryJournal(journal.database))
    with pytest.raises(sqlite3.IntegrityError):
        reopened.record_approved_intent(request, enabled=True)
    with pytest.raises(PermissionError):
        reopened.claim(record, confirmed_binding="0" * 64)
    reopened.claim(record, confirmed_binding=request.binding_sha256)
    with pytest.raises(PermissionError, match="claimed"):
        store.claim(record, confirmed_binding=request.binding_sha256)
    assert journal.get(record.transaction_id).state == "prepared"


def test_expired_intent_and_remote_dispatch_are_denied(monkeypatch, tmp_path: Path) -> None:
    journal, record = _record(tmp_path)
    store = CommitIntentStore(journal)
    request = _request(record)
    monkeypatch.setattr(windows_commit_intent.time, "time", lambda: 1000)
    store.record_approved_intent(request, enabled=True)
    monkeypatch.setattr(windows_commit_intent.time, "time", lambda: 1300)
    with pytest.raises(PermissionError, match="expired"):
        store.claim(record, confirmed_binding=request.binding_sha256)
    with pytest.raises(PermissionError, match="maintenance"):
        execute_reviewed_commit(
            store, record.transaction_id, tmp_path, confirmed_binding=request.binding_sha256,
        )
    for family in ("windows", "linux", "darwin"):
        assert not native_file_request_allowed(
            request.type, family=family,
            verified_read_enabled=True, replacement_prepare_enabled=True,
        )


@pytest.mark.asyncio
async def test_commit_approval_cannot_be_prepare_approval(tmp_path: Path) -> None:
    _, record = _record(tmp_path)
    store = ApprovalStore()
    target = replacement_commit_approval_target(commit_binding_sha256(record))
    grant, secret = await store.issue(
        agent_id="server-01", operation="file.replacement.commit", target=target, ttl_s=60,
    )
    args = dict(
        approval_id=grant.approval_id, secret=secret, agent_id="server-01",
        target=target, operation="file.replacement.commit",
    )
    with pytest.raises(ApprovalError):
        await store.consume(**(args | {"operation": "file.replacement.prepare"}))
    await store.consume(**args)
    with pytest.raises(ApprovalError):
        await store.consume(**args)


@pytest.mark.skipif(os.name != "nt", reason="Windows local commit")
def test_local_commit_requires_intent_and_preserves_backups(tmp_path: Path) -> None:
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
    request = _request(record)
    with pytest.raises(PermissionError, match="intent"):
        execute_reviewed_commit(
            store, record.transaction_id, root, confirmed_binding=request.binding_sha256,
            exclusive_maintenance=True,
        )
    assert original.read_bytes() == b"original"
    store.record_approved_intent(request, enabled=True)
    observed = execute_reviewed_commit(
        store, record.transaction_id, root, confirmed_binding=request.binding_sha256,
        exclusive_maintenance=True,
    )
    assert observed.original == "replacement"
    assert original.read_bytes() == b"replacement"
    assert record.backup.read_bytes() == b"original"


def test_intent_dispatch_requires_own_opt_in_and_never_allows_execute() -> None:
    for family in ("windows", "linux", "darwin"):
        assert native_file_request_allowed(
            "file_replacement_commit_intent_request", family=family,
            verified_read_enabled=True, replacement_prepare_enabled=True,
            commit_intent_enabled=True,
        ) == (family == "windows")
        assert not native_file_request_allowed(
            "file_replacement_commit_request", family=family,
            verified_read_enabled=True, replacement_prepare_enabled=True,
            commit_intent_enabled=True,
        )


@pytest.mark.skipif(os.name != "nt", reason="Windows native intent preparation")
def test_remote_intent_records_only_and_rejects_replay(tmp_path: Path) -> None:
    from remote_mcp_commander.agent.windows_remote_prepare import record_remote_commit_intent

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
    request = _request(record)
    assert record_remote_commit_intent(request, roots=[root], store=store).rejected
    assert record_remote_commit_intent(
        request, roots=[], store=store, enabled=True,
    ).rejected
    result = record_remote_commit_intent(request, roots=[root], store=store, enabled=True)
    assert result.recorded and not result.rejected
    assert result.binding_sha256 == request.binding_sha256
    assert record_remote_commit_intent(
        request, roots=[root], store=store, enabled=True,
    ).rejected
    assert journal.get(record.transaction_id) == record
    assert original.read_bytes() == record.backup.read_bytes() == b"original"
    assert record.candidate.read_bytes() == b"replacement"
