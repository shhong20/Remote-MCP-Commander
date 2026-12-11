import asyncio
import os
from threading import Event

import pytest

from remote_mcp_commander.agent import capabilities, system_ops, windows_scm
from remote_mcp_commander.agent.platform_adapter import adapter_for
from remote_mcp_commander.config import Settings


@pytest.mark.parametrize("name", ["", " leading", "trailing ", "a/b", "a\\b", "a\x00b"])
def test_invalid_service_names(name: str) -> None:
    with pytest.raises(ValueError):
        windows_scm.validate_service_name(name)


@pytest.mark.parametrize("state, expected, pid", [
    (1, "stopped", None), (2, "start_pending", None), (3, "stop_pending", None),
    (4, "running", 123), (5, "continue_pending", 123), (6, "pause_pending", 123),
    (7, "paused", 123), (999, "unknown", None),
])
def test_native_state_and_pid_projection(state, expected, pid) -> None:
    status = windows_scm._ServiceStatusProcess(dwCurrentState=state, dwProcessId=123)
    observation = windows_scm._observe("Example", status)
    assert observation.state == expected and observation.pid == pid


def test_native_bounds_and_platform_guard() -> None:
    for limit in (0, 501):
        with pytest.raises(ValueError):
            windows_scm.enumerate_services(limit=limit)
    if os.name != "nt":
        with pytest.raises(OSError, match="unavailable"):
            windows_scm.query_service("EventLog")
        with pytest.raises(OSError, match="unavailable"):
            windows_scm.enumerate_services()


@pytest.mark.asyncio
async def test_scm_route_is_opt_in_read_only(monkeypatch) -> None:
    adapter = adapter_for("Windows", "nt")
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter)
    monkeypatch.setattr(capabilities, "native_adapter", lambda: adapter)
    calls = []

    def fake(name):
        calls.append(name)
        return windows_scm.ServiceObservation(name, "running", 123, 32)

    monkeypatch.setattr(system_ops, "query_service", fake)
    assert (await system_ops.service_status("r", "EventLog", 1)).rejected
    assert not calls
    result = await system_ops.service_status("r", "EventLog", 1, windows_scm_enabled=True)
    assert not result.rejected and result.active_state == "active"
    assert result.sub_state == "running" and calls == ["EventLog"]
    assert (await system_ops.service_action("r", "EventLog", "start", 1)).rejected
    for mode, enabled in (("personal", False), ("hardened", True), ("personal", True)):
        settings = Settings(_env_file=None, operation_mode=mode, windows_scm_read_enabled=enabled)
        caps = capabilities.detect_capabilities(settings, [])
        assert ("service.status_windows_scm" in caps) == (mode == "personal" and enabled)
        assert "service.action" not in caps and "service.logs" not in caps


@pytest.mark.skipif(os.name != "nt", reason="native SCM read-only inspection")
def test_native_scm_enumeration_and_status() -> None:
    page = windows_scm.enumerate_services(limit=1)
    assert len(page.services) == 1 and page.truncated
    service = windows_scm.query_service("EventLog")
    assert service.name == "EventLog" and service.state in windows_scm._STATES.values()
    assert service.service_type
    with pytest.raises(OSError) as exc:
        windows_scm.query_service("RemoteMcpCommanderNonexistentService_8b43ed")
    assert exc.value.winerror == 1060


@pytest.mark.skipif(os.name != "nt", reason="native SCM read-only inspection")
@pytest.mark.asyncio
async def test_native_scm_status_existing_protocol() -> None:
    result = await system_ops.service_status("r", "EventLog", 10, windows_scm_enabled=True)
    assert not result.rejected and result.returncode == 0, result
    assert result.sub_state in windows_scm._STATES.values()
    assert result.unit_file_state is None


@pytest.mark.asyncio
async def test_timed_out_native_query_retains_single_flight(monkeypatch) -> None:
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter_for("Windows", "nt"))
    entered, release = Event(), Event()
    calls = []

    def blocking(name):
        calls.append(name)
        entered.set()
        release.wait(5)
        return windows_scm.ServiceObservation(name, "running", 123, 32)

    monkeypatch.setattr(system_ops, "query_service", blocking)
    task = asyncio.create_task(
        system_ops.service_status("r", "EventLog", 0.25, windows_scm_enabled=True),
    )
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        result = await task
        assert result.error == "Windows SCM query timed out"
        denied = await system_ops.service_status(
            "next", "EventLog", 1, windows_scm_enabled=True,
        )
        assert denied.rejected and denied.error == "Windows SCM query already active"
        assert calls == ["EventLog"]
    finally:
        release.set()
        async with asyncio.timeout(3):
            while system_ops._SCM_QUERY_LOCK.locked():
                await asyncio.sleep(0.01)
        await task


@pytest.mark.asyncio
async def test_remote_list_route_bounded_and_opt_in(monkeypatch) -> None:
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter_for("Windows", "nt"))
    calls = []

    def fake(*, limit):
        calls.append(limit)
        return windows_scm.ServiceEnumeration(
            (windows_scm.ServiceObservation("Example", "running", 123, 32, "Example"),),
            True,
        )

    monkeypatch.setattr(system_ops, "enumerate_services", fake)
    assert (await system_ops.list_windows_services("r", 1, 1)).rejected
    assert not calls
    assert (await system_ops.list_windows_services(
        "r", 501, 1, windows_scm_enabled=True,
    )).rejected
    result = await system_ops.list_windows_services("r", 1, 1, windows_scm_enabled=True)
    assert not result.rejected and result.truncated and len(result.services) == 1
    assert result.services[0].pid == 123 and calls == [1]
