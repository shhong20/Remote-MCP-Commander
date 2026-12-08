import time

import pytest

from remote_mcp_commander.agent import macos_launchd as launchd
from remote_mcp_commander.agent import macos_launchd_control as control

_LABEL = "com.example.fixture"
_TARGET = "gui/501/" + _LABEL


def raw(state, pid=None, kind="LaunchAgent"):
    return (
        f"{_TARGET} = {{\n\ttype = {kind}\n\tstate = {state}\n"
        "\tprogram = /private/fixture\n"
        + (f"\tpid = {pid}\n" if pid is not None else "")
        + "}\n"
    ).encode()


@pytest.fixture
def fake(monkeypatch):
    calls = []
    responses = []
    monkeypatch.setattr(launchd, "_local_uid", lambda: 501)

    def capture(argv, timeout, **kwargs):
        calls.append(argv)
        assert 0 < timeout <= 15
        if argv[1] == "print":
            result = responses.pop(0)
            if isinstance(result, Exception):
                raise result
            return result
        assert argv[1] == "kickstart"
        return b""

    monkeypatch.setattr(launchd, "_capture", capture)
    return calls, responses


def run(action="start", **kwargs):
    options = dict(
        expected_state="not_running", approved=True,
        allowed_services=(("gui", _LABEL),), timeout=1,
    )
    options.update(kwargs)
    return control.control_service(_LABEL, "gui", action, **options)


def test_start_native_argv(fake):
    calls, responses = fake
    responses.extend([raw("not running"), raw("running", 100)])
    result = run()
    assert result.outcome == "completed" and result.final_pid == 100
    assert calls == [
        ["/bin/launchctl", "print", _TARGET],
        ["/bin/launchctl", "kickstart", _TARGET],
        ["/bin/launchctl", "print", _TARGET],
    ]


def test_restart_checks_pid_and_replacement(fake):
    calls, responses = fake
    responses.extend([raw("running", 100), raw("running", 100), raw("running", 101)])
    result = run("restart", expected_state="running", expected_pid=100)
    assert result.outcome == "completed" and result.initial_pid == 100
    assert result.final_pid == 101
    assert calls.count(["/bin/launchctl", "kickstart", "-k", _TARGET]) == 1


@pytest.mark.parametrize("options", [
    {"approved": False}, {"allowed_services": ()},
    {"allowed_services": (("user", _LABEL),)},
    {"expected_state": "unknown"}, {"expected_pid": 42},
    {"timeout": 16}, {"timeout": float("nan")},
    {"deadline": float("inf")},
])
def test_policy_rejected_without_native_calls(fake, options):
    calls, _ = fake
    with pytest.raises(control.ControlRejected):
        run(**options)
    assert not calls


@pytest.mark.parametrize("domain,label,action", [
    ("system", _LABEL, "start"),
    ("gui", "com.apple.fixture", "start"),
    ("gui", _LABEL, "stop"),
    ("gui", _LABEL, "bootout"),
])
def test_no_system_apple_or_unload_actions(fake, domain, label, action):
    calls, _ = fake
    with pytest.raises(control.ControlRejected):
        control.control_service(
            label, domain, action, expected_state="not_running", approved=True,
            allowed_services=((domain, label),),
        )
    assert not calls


@pytest.mark.parametrize("observation", [
    raw("running", 100), raw("waiting"), raw("not running", kind="LaunchDaemon"),
    raw("not running", kind="Submitted"),
    b"unexpected native output",
    launchd.LaunchdQueryError("private detail"),
])
def test_preflight_rejected_before_dispatch(fake, observation):
    calls, responses = fake
    responses.append(observation)
    with pytest.raises(control.ControlRejected) as exc:
        run()
    assert "private" not in str(exc.value)
    assert all(argv[1] == "print" for argv in calls)


def test_restart_requires_matching_pid(fake):
    calls, responses = fake
    responses.append(raw("running", 101))
    with pytest.raises(control.ControlRejected):
        run("restart", expected_state="running", expected_pid=100)
    assert len(calls) == 1


def test_after_dispatch_query_failure_uncertain(fake):
    calls, responses = fake
    responses.extend([raw("not running"), launchd.LaunchdQueryError("private detail")])
    result = run()
    assert result.outcome == "uncertain" and result.dispatched
    assert result.final_pid is None and "private" not in repr(result)
    assert sum(argv[1] == "kickstart" for argv in calls) == 1


def test_native_dispatch_failure_no_retry(fake, monkeypatch):
    calls, responses = fake
    responses.append(raw("not running"))
    capture = launchd._capture

    def fail(argv, timeout, **kwargs):
        if argv[1] == "kickstart":
            calls.append(argv)
            raise launchd.LaunchdQueryError("private detail")
        return capture(argv, timeout, **kwargs)

    monkeypatch.setattr(launchd, "_capture", fail)
    result = run()
    assert result.outcome == "uncertain" and result.dispatched
    assert len(calls) == 2 and "private" not in repr(result)


def test_expired_or_concurrent_request_does_not_dispatch(fake):
    calls, _ = fake
    with pytest.raises(control.ControlRejected):
        run(deadline=time.monotonic() - 1)
    assert control._LOCK.acquire(blocking=False)
    try:
        with pytest.raises(control.ControlRejected):
            run()
    finally:
        control._LOCK.release()
    assert not calls


def test_root_denied(fake, monkeypatch):
    calls, _ = fake
    monkeypatch.setattr(launchd, "_local_uid", lambda: 0)
    with pytest.raises(control.ControlRejected):
        run()
    assert not calls
