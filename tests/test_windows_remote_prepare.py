import base64
import hashlib
import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from remote_mcp_commander.agent.capabilities import native_file_request_allowed
from remote_mcp_commander.agent.windows_recovery_journal import RecoveryJournal
from remote_mcp_commander.agent.windows_remote_prepare import (
    configured_recovery_journal_path,
    inspect_approved_replacement,
    prepare_approved_replacement,
)
from remote_mcp_commander.gateway.approvals import (
    ApprovalError,
    ApprovalStore,
    replacement_prepare_approval_target,
)
from remote_mcp_commander.protocol import (
    ReplacementPrepareBody,
    ReplacementPrepareRequest,
    ReplacementStatusRequest,
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _request(path: Path) -> ReplacementPrepareRequest:
    return ReplacementPrepareRequest(
        request_id="prepare", path=str(path), expected_sha256=_sha(b"original"),
        sha256=_sha(b"replacement"), size=11,
        data_base64=base64.b64encode(b"replacement").decode("ascii"),
        approved_prepare=True,
    )


def test_prepare_protocol_cannot_carry_commit_or_approval_secret(tmp_path: Path) -> None:
    payload = _request(tmp_path / "original").model_dump()
    for extra in ({"commit": True}, {"overwrite": True}, {"approval_secret": "secret"}):
        with pytest.raises(ValidationError):
            ReplacementPrepareRequest.model_validate(payload | extra)
    with pytest.raises(ValidationError):
        ReplacementPrepareRequest.model_validate(payload | {"size": 262145})
    body = {key: value for key, value in payload.items() if key not in {
        "type", "request_id", "approved_prepare",
    }}
    with pytest.raises(ValidationError):
        ReplacementPrepareBody.model_validate(body)


@pytest.mark.asyncio
async def test_prepare_approval_binds_both_hashes_and_is_not_upload_approval() -> None:
    store = ApprovalStore()
    path = r"C:\Workspace\original.txt"
    digest = _sha(b"original")
    new = _sha(b"replacement")
    target = replacement_prepare_approval_target(path, digest, new, 11)
    grant, secret = await store.issue(
        agent_id="server-01", operation="file.replacement.prepare", target=target, ttl_s=60,
    )
    binding = dict(
        approval_id=grant.approval_id, secret=secret, agent_id="server-01",
        operation="file.replacement.prepare", target=target,
    )
    for changes in (
        {"operation": "file.upload.create"},
        {"agent_id": "server-02"},
        {"target": replacement_prepare_approval_target(path, "0" * 64, new, 11)},
        {"target": replacement_prepare_approval_target(path, digest, "0" * 64, 11)},
        {"target": replacement_prepare_approval_target(path, digest, new, 12)},
        {"target": replacement_prepare_approval_target(path + ".other", digest, new, 11)},
    ):
        with pytest.raises(ApprovalError):
            await store.consume(**(binding | changes))
    await store.consume(**binding)
    with pytest.raises(ApprovalError):
        await store.consume(**binding)


def test_prepare_defaults_to_denied_and_validates_content_before_io(tmp_path: Path) -> None:
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    request = _request(tmp_path / "original")
    assert prepare_approved_replacement(request, roots=[tmp_path], journal=journal).rejected
    for invalid in (
        request.model_copy(update={"approved_prepare": False}),
        request.model_copy(update={"data_base64": "!!!!"}),
        request.model_copy(update={"size": 10}),
        request.model_copy(update={"sha256": "0" * 64}),
    ):
        result = prepare_approved_replacement(
            invalid, roots=[tmp_path], journal=journal, enabled=True,
        )
        assert result.rejected
    assert journal.pending() == []
    assert not native_file_request_allowed(
        "file_replacement_prepare_request", family="windows",
        verified_read_enabled=True, approved_upload_enabled=True,
    )


@pytest.mark.skipif(os.name != "nt", reason="Windows native replacement preparation")
def test_approved_prepare_only_preserves_original(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    original = root / "한글.txt"
    original.write_bytes(b"original")
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    request = _request(original)
    result = prepare_approved_replacement(
        request, roots=[root], journal=journal, enabled=True,
    )
    assert not result.rejected, result.error
    assert result.state == "prepared" and result.transaction_id is not None
    record = journal.get(result.transaction_id)
    assert original.read_bytes() == record.backup.read_bytes() == b"original"
    assert record.candidate.read_bytes() == b"replacement"


def test_prepare_dispatch_is_explicit_and_commit_remains_denied() -> None:
    for family in ("windows", "linux", "darwin"):
        assert native_file_request_allowed(
            "file_replacement_prepare_request", family=family,
            verified_read_enabled=True, replacement_prepare_enabled=True,
        ) == (family == "windows")
        assert not native_file_request_allowed(
            "file_replacement_commit_request", family=family,
            verified_read_enabled=True, replacement_prepare_enabled=True,
        )


@pytest.mark.skipif(os.name != "nt", reason="Windows journal placement")
def test_journal_must_exist_outside_exported_roots(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    inside = root / "journal.sqlite"
    inside.touch()
    outside = tmp_path / "journal.sqlite"
    assert configured_recovery_journal_path(str(outside), [root]) is None
    outside.touch()
    assert configured_recovery_journal_path(str(inside), [root]) is None
    assert configured_recovery_journal_path(str(outside), [root]) == outside.resolve()


def test_status_request_is_read_only_contract(tmp_path: Path) -> None:
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    request = ReplacementStatusRequest(request_id="status", transaction_id="a" * 32)
    for extra in ({"commit": True}, {"path": "anything"}, {"restore": True}):
        with pytest.raises(ValidationError):
            ReplacementStatusRequest.model_validate(request.model_dump() | extra)
    assert inspect_approved_replacement(request, roots=[tmp_path], journal=journal).rejected
    assert not native_file_request_allowed(
        "file_replacement_status_request", family="windows", verified_read_enabled=True,
    )
    assert native_file_request_allowed(
        "file_replacement_status_request", family="windows",
        verified_read_enabled=True, replacement_prepare_enabled=True,
    )
    assert not native_file_request_allowed(
        "file_replacement_status_request", family="linux",
        verified_read_enabled=True, replacement_prepare_enabled=True,
    )


@pytest.mark.skipif(os.name != "nt", reason="Windows transaction inspection")
def test_status_detects_tamper_and_revoked_root_without_writing(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    original = root / "original.txt"
    original.write_bytes(b"original")
    journal = RecoveryJournal(tmp_path / "journal.sqlite")
    prepared = prepare_approved_replacement(
        _request(original), roots=[root], journal=journal, enabled=True,
    )
    assert not prepared.rejected, prepared.error
    assert prepared.transaction_id is not None
    request = ReplacementStatusRequest(
        request_id="status", transaction_id=prepared.transaction_id,
    )
    record = journal.get(prepared.transaction_id)
    status = inspect_approved_replacement(
        request, roots=[root], journal=journal, enabled=True,
    )
    assert status.ready_for_review and status.original_identity_matches
    assert status.state == "prepared" and status.candidate == "replacement"
    assert status.recovery == "original" and status.native_backup == "missing"
    assert inspect_approved_replacement(
        request, roots=[], journal=journal, enabled=True,
    ).rejected
    assert inspect_approved_replacement(
        request.model_copy(update={"transaction_id": "f" * 32}),
        roots=[root], journal=journal, enabled=True,
    ).rejected
    record.candidate.write_bytes(b"tampered")
    changed = inspect_approved_replacement(
        request, roots=[root], journal=journal, enabled=True,
    )
    assert not changed.ready_for_review and changed.candidate == "changed"
    assert journal.get(record.transaction_id) == record
    assert original.read_bytes() == record.backup.read_bytes() == b"original"
    assert record.candidate.read_bytes() == b"tampered"
