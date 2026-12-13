from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from remote_mcp_commander.agent.session_diagnostics import session_diagnostics
from remote_mcp_commander.agent.windows_conpty_async import ConPtySnapshot
from remote_mcp_commander.agent.windows_conpty_sessions import WindowsPtySessionManager
from remote_mcp_commander.protocol import (
    CommandSessionSnapshot,
    PtySessionSnapshot,
    RuntimeSessionInfo,
)


@pytest.mark.parametrize("state,options,expected", [
    ("running", {}, ("running", "enabled")),
    ("running", {"input_closed": True}, ("running", "closed")),
    ("running", {"starting": True}, ("starting", "unavailable")),
    ("running", {"finishing": True}, ("finishing", "unavailable")),
    ("running", {"finishing": True, "input_closed": True}, ("finishing", "closed")),
    ("completed", {}, ("finished", "closed")),
    ("failed", {}, ("finished", "closed")),
    ("timed_out", {}, ("finished", "closed")),
    ("cancelled", {}, ("finished", "closed")),
])
def test_session_state_mapping(state, options, expected):
    assert session_diagnostics(state, input_enabled=True, **options) == expected


@pytest.mark.parametrize("state,enabled,expected", [
    ("starting", True, ("starting", "unavailable")),
    ("running", True, ("running", "enabled")),
    ("running", False, ("running", "disabled")),
    ("closing", True, ("finishing", "unavailable")),
    ("completed", True, ("finished", "closed")),
])
def test_conpty_projection(state, enabled, expected):
    session = SimpleNamespace(accepts_input=enabled, started_at=datetime.now(UTC))
    result = WindowsPtySessionManager._diagnostics(session, ConPtySnapshot(state=state))
    assert (result["lifecycle_phase"], result["input_state"]) == expected


def test_legacy_diagnostics_are_optional():
    for cls, extra in (
        (CommandSessionSnapshot, {"request_id": "r"}),
        (PtySessionSnapshot, {"request_id": "r"}),
        (RuntimeSessionInfo, {"kind": "command"}),
    ):
        value = cls.model_validate(
            {"session_id": "a" * 32, "state": "running", **extra},
        )
        assert value.lifecycle_phase is None and value.input_state is None
