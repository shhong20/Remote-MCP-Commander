import asyncio
import json
from threading import Event

import pytest
from fastapi import HTTPException

from remote_mcp_commander.agent import capabilities, system_ops
from remote_mcp_commander.agent.platform_adapter import adapter_for
from remote_mcp_commander.agent.windows_scm_control import ControlResult
from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.gateway.approvals import ApprovalStore, windows_service_control_target
from remote_mcp_commander.protocol import (
    WindowsServiceControlBody,
    WindowsServiceControlRequest,
    WindowsServiceControlResult,
)


def settings(**kwargs):
    values = dict(
        operation_mode="personal", windows_scm_read_enabled=True,
        windows_scm_control_enabled=True, windows_scm_control_services_json='["Fixture"]',
    )
    values.update(kwargs)
    return Settings(_env_file=None, **values)


def request(**kwargs):
    values = dict(request_id="r", name="Fixture", action="restart",
                  expected_state="running", approved=True)
    values.update(kwargs)
    return WindowsServiceControlRequest(**values)


@pytest.mark.asyncio
async def test_agent_policy_and_capability(monkeypatch):
    adapter = adapter_for("Windows", "nt")
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter)
    monkeypatch.setattr(capabilities, "native_adapter", lambda: adapter)
    calls = []

    def fake(name, action, **kwargs):
        calls.append((name, action, kwargs))
        return ControlResult(action, "running", "running", "completed", True)

    monkeypatch.setattr(system_ops, "control_service", fake)
    for disabled in (
        settings(operation_mode="hardened"), settings(windows_scm_read_enabled=False),
        settings(windows_scm_control_enabled=False),
        settings(windows_scm_control_services_json="[]"),
        settings(windows_scm_control_services_json="{}"),
    ):
        assert "service.control_windows_scm" not in capabilities.detect_capabilities(disabled, [])
        result = await system_ops.windows_service_control(request(), disabled)
        assert result.outcome == "rejected" and result.dispatched is False
    assert (await system_ops.windows_service_control(
        request(approved=False), settings(),
    )).outcome == "rejected"
    assert not calls
    assert "service.control_windows_scm" in capabilities.detect_capabilities(settings(), [])
    result = await system_ops.windows_service_control(request(), settings())
    assert result.outcome == "completed" and len(calls) == 1
    assert calls[0][2]["expected_state"] == "running"
    assert calls[0][2]["allowed_services"] == frozenset({"fixture"})


@pytest.mark.asyncio
async def test_control_timeout_keeps_query_lock(monkeypatch):
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter_for("Windows", "nt"))
    entered, release = Event(), Event()

    def fake(*args, **kwargs):
        entered.set()
        release.wait(5)
        return ControlResult("restart", "running", "running", "completed", True)

    monkeypatch.setattr(system_ops, "control_service", fake)
    task = asyncio.create_task(system_ops.windows_service_control(
        request(), settings(exec_timeout_s=0.25),
    ))
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        result = await task
        assert result.outcome == "uncertain" and result.dispatched is None
        denied = await system_ops.service_status("r2", "Fixture", 1, windows_scm_enabled=True)
        assert denied.rejected
    finally:
        release.set()
        async with asyncio.timeout(3):
            while system_ops._SCM_QUERY_LOCK.locked():
                await asyncio.sleep(0.01)
        await task


@pytest.mark.asyncio
async def test_gateway_approval_binding_single_use_and_secret_redaction(monkeypatch):
    sent, audit = [], []
    identifier = "scm-control-ci"
    store = ApprovalStore()

    class Socket:
        async def send_text(self, raw):
            payload = json.loads(raw)
            sent.append(payload)
            connection.pending[payload["request_id"]].set_result(WindowsServiceControlResult(
                request_id=payload["request_id"], name=payload["name"], action=payload["action"],
                initial_state="running", final_state="running",
                outcome="completed", dispatched=True,
            ))

    connection = gateway.AgentConnection(
        websocket=Socket(), platform="Windows-11",  # type: ignore[arg-type]
    )
    connection.capabilities = ["service.control_windows_scm"]
    gateway.connections[identifier] = connection
    monkeypatch.setattr(gateway, "approval_store", lambda: store)
    monkeypatch.setattr(gateway, "audit_required", lambda *a, **kw: audit.append((a, kw)))
    target = windows_service_control_target("Fixture", "restart", "running")
    assert target == windows_service_control_target("fixture", "restart", "running")
    gateway.validate_approval_target("service.windows_scm.restart", target)
    grant, secret = await store.issue(
        agent_id=identifier, operation="service.windows_scm.restart", target=target, ttl_s=60,
    )
    body = WindowsServiceControlBody(
        name="Fixture", action="restart", expected_state="running",
        approval_id=grant.approval_id, approval_secret=secret,
    )
    try:
        for candidate, policy in (
            (body, settings(windows_scm_control_enabled=False)),
            (body, settings(windows_scm_control_services_json="[]")),
            (body.model_copy(update={"expected_state": "stopped"}), settings()),
            (body.model_copy(update={"action": "stop"}), settings()),
        ):
            with pytest.raises(HTTPException) as exc:
                await gateway.control_windows_service(identifier, candidate, policy)
            assert exc.value.status_code == 403
        assert not sent
        result = await gateway.control_windows_service(identifier, body, settings())
        assert result.outcome == "completed" and len(sent) == 1
        assert sent[0]["approved"] is True
        assert "approval_secret" not in sent[0] and secret not in repr(audit)
        with pytest.raises(HTTPException) as exc:
            await gateway.control_windows_service(identifier, body, settings())
        assert exc.value.status_code == 403 and len(sent) == 1
        assert not connection.pending
    finally:
        gateway.connections.pop(identifier, None)
