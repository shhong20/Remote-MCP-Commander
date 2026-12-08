import os
import time
from contextlib import contextmanager

import pytest

from remote_mcp_commander.agent import windows_scm as scm
from remote_mcp_commander.agent import windows_scm_control as control


class FakeService:
    def __init__(self, state=4, *, service_type=16, accepts=1):
        self.state = state
        self.service_type = service_type
        self.accepts = accepts
        self.calls = []
        self.dependencies = False
        self.dependents = False

    def status(self):
        return scm._ServiceStatusProcess(
            dwCurrentState=self.state, dwServiceType=self.service_type,
            dwControlsAccepted=self.accepts,
        )

    def assert_start_safe(self):
        if self.dependencies:
            raise control.ControlRejected("dependencies")

    def assert_stop_safe(self):
        if self.dependents:
            raise control.ControlRejected("dependents")

    def start(self):
        self.calls.append("start")
        self.state = 4

    def stop(self):
        self.calls.append("stop")
        self.state = 1


@pytest.fixture
def fake(monkeypatch):
    service = FakeService()

    @contextmanager
    def open_service(name, action):
        assert name == "Fixture"
        yield service

    monkeypatch.setattr(control, "_open", open_service)
    return service


def run(action, expected="running", **kwargs):
    options = dict(approved=True, allowed_services=("fixture",), timeout=1)
    options.update(kwargs)
    return control.control_service("Fixture", action, expected_state=expected, **options)


@pytest.mark.parametrize("action,state,expected,calls,final", [
    ("start", 1, "stopped", ["start"], "running"),
    ("stop", 4, "running", ["stop"], "stopped"),
    ("restart", 4, "running", ["stop", "start"], "running"),
    ("start", 4, "running", [], "running"),
    ("stop", 1, "stopped", [], "stopped"),
])
def test_control_transitions(fake, action, state, expected, calls, final):
    fake.state = state
    result = run(action, expected)
    assert fake.calls == calls
    assert result.final_state == final
    assert result.outcome == ("completed" if calls else "no_change")
    assert result.dispatched == bool(calls)


@pytest.mark.parametrize("kwargs", [
    {"approved": False}, {"allowed_services": ()}, {"timeout": float("nan")},
    {"timeout": 31}, {"timeout": 0},
])
def test_rejects_policy_before_open(fake, kwargs):
    with pytest.raises(control.ControlRejected):
        run("restart", **kwargs)
    assert fake.calls == []


@pytest.mark.parametrize("attribute,value", [
    ("state", 2), ("state", 1), ("service_type", 32), ("accepts", 0),
    ("dependencies", True), ("dependents", True),
])
def test_restart_preconditions_before_stop(fake, attribute, value):
    setattr(fake, attribute, value)
    with pytest.raises(control.ControlRejected):
        run("restart")
    assert not fake.calls


def test_restart_failure_never_retries(fake, monkeypatch):
    def fail():
        fake.calls.append("start")
        raise OSError("private native detail")

    monkeypatch.setattr(fake, "start", fail)
    result = run("restart")
    assert fake.calls == ["stop", "start"]
    assert result.outcome == "uncertain" and result.dispatched
    assert "private" not in repr(result)


def test_restart_stop_timeout_never_starts(fake, monkeypatch):
    def stop():
        fake.calls.append("stop")
        fake.state = 3

    monkeypatch.setattr(fake, "stop", stop)
    result = run("restart", timeout=0.1)
    assert fake.calls == ["stop"]
    assert result.outcome == "uncertain"


def test_concurrent_control_rejected(fake):
    assert control._LOCK.acquire(blocking=False)
    try:
        with pytest.raises(control.ControlRejected):
            run("restart")
    finally:
        control._LOCK.release()
    assert not fake.calls


@pytest.mark.skipif(os.name == "nt", reason="non-Windows platform guard")
def test_native_entry_not_available_on_posix():
    with pytest.raises(OSError, match="unavailable"):
        run("restart")


def test_expired_deadline_never_dispatches(fake):
    with pytest.raises(control.ControlRejected, match="deadline expired"):
        run("restart", deadline=time.monotonic() - 1)
    assert not fake.calls
