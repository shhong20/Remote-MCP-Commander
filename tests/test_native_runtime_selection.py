import os
import tempfile
from pathlib import Path

import pytest

from remote_mcp_commander import native_runtime_selection as selection
from remote_mcp_commander.runtime_lock import RuntimeLockError

_ARGS = ("a" * 64, "b" * 64, "c" * 64)


def exercise_selection(root, monkeypatch):
    monkeypatch.setattr(selection, "_qualify", lambda *args, **kwargs: _ARGS)
    directory = root / "selection"
    pending = selection.prepare_selection(directory=directory)
    assert pending["selected_inventory_sha256"] == _ARGS[1]
    inspection = dict(
        directory=directory, expected_plan_sha256=_ARGS[0],
        previous_inventory_sha256=_ARGS[1], proposed_inventory_sha256=_ARGS[2],
        expected_selection_sha256=pending["selection_sha256"],
    )
    publish = selection.create_token

    def interrupted_before(*args):
        raise OSError("fixture interrupted before publication")

    monkeypatch.setattr(selection, "create_token", interrupted_before)
    with pytest.raises(OSError):
        selection.commit_selection(
            directory=directory, expected_selection_sha256=pending["selection_sha256"],
        )
    assert selection.inspect_selection(**inspection) == pending

    def interrupted_after(*args):
        publish(*args)
        raise OSError("fixture interrupted after publication")

    monkeypatch.setattr(selection, "create_token", interrupted_after)
    with pytest.raises(OSError):
        selection.commit_selection(
            directory=directory, expected_selection_sha256=pending["selection_sha256"],
        )
    result = selection.inspect_selection(**inspection)
    assert result["committed"] and result["selected_inventory_sha256"] == _ARGS[2]
    assert not result["applied"] and not result["activated"]
    monkeypatch.setattr(selection, "create_token", publish)
    with pytest.raises(RuntimeLockError, match="already committed"):
        selection.commit_selection(
            directory=directory, expected_selection_sha256=pending["selection_sha256"],
        )
    with pytest.raises(RuntimeLockError, match="independent selection"):
        selection.inspect_selection(**dict(inspection, expected_selection_sha256="0" * 64))
    (directory / "unexpected").write_bytes(b"extra")
    with pytest.raises((RuntimeLockError, PermissionError)):
        selection.inspect_selection(**inspection)


@pytest.mark.skipif(os.name != "posix", reason="POSIX protected selection fixture")
def test_atomic_selection_reconciliation(monkeypatch):
    if os.getuid() == 0:
        pytest.skip("ordinary user required")
    with tempfile.TemporaryDirectory(dir=Path.home()) as raw:
        exercise_selection(Path(raw), monkeypatch)


def test_reject_same_inventory():
    with pytest.raises(ValueError, match="distinct"):
        selection._marker(_ARGS[0], _ARGS[1], _ARGS[1], "intent")
