import os
import tempfile
from pathlib import Path

import pytest

from remote_mcp_commander import native_transition_journal as journal
from remote_mcp_commander.runtime_lock import RuntimeLockError

_PLAN = "a" * 64


def exercise_journal(root, monkeypatch):
    monkeypatch.setattr(journal, "_separate_journal", lambda *args: None)
    monkeypatch.setattr(journal, "plan_runtime_transition", lambda **kwargs: {
        "ok": True, "applied": False, "plan_sha256": _PLAN,
    })
    directory = root / "journal"
    params = {
        "directory": directory, "previous": {}, "proposed": {},
        "operation": "update", "expected_plan_sha256": _PLAN,
    }
    result = journal.prepare_transition_journal(**params)
    assert result["status"] == "pending_review" and result["requires_local_review"]
    assert not result["applied"]
    inspection = {
        "directory": directory, "expected_plan_sha256": _PLAN,
        "expected_intent_sha256": result["intent_sha256"],
    }
    assert journal.inspect_transition_journal(**inspection) == result
    with pytest.raises(OSError):
        journal.prepare_transition_journal(**params)
    cancelled = journal.close_transition_journal(**inspection, decision="cancel")
    assert cancelled["status"] == "cancelled_without_switch"
    assert not cancelled["applied"]
    with pytest.raises(RuntimeLockError, match="already closed"):
        journal.close_transition_journal(**inspection, decision="cancel")
    file = directory / "0002-cancelled.json"
    if os.name == "posix":
        file.chmod(0o600)
    file.write_bytes(b"partial")
    with pytest.raises(RuntimeLockError, match="record mismatch"):
        journal.inspect_transition_journal(**inspection)


@pytest.mark.skipif(os.name != "posix", reason="POSIX protected journal fixture")
def test_protected_transition_journal(monkeypatch):
    if os.getuid() == 0:
        pytest.skip("ordinary user required")
    with tempfile.TemporaryDirectory(dir=Path.home()) as raw:
        exercise_journal(Path(raw), monkeypatch)


def test_failed_plan_creates_no_journal(tmp_path, monkeypatch):
    monkeypatch.setattr(journal, "_separate_journal", lambda *args: None)
    monkeypatch.setattr(journal, "plan_runtime_transition", lambda **kwargs: {
        "ok": True, "applied": False, "plan_sha256": "b" * 64,
    })
    path = tmp_path / "journal"
    with pytest.raises(RuntimeLockError, match="plan differs"):
        journal.prepare_transition_journal(
            directory=path, previous={}, proposed={}, operation="update",
            expected_plan_sha256=_PLAN,
        )
    assert not path.exists()


def test_invalid_independent_digest_rejected(tmp_path):
    with pytest.raises(ValueError):
        journal.inspect_transition_journal(
            directory=tmp_path, expected_plan_sha256="invalid",
            expected_intent_sha256=_PLAN,
        )
