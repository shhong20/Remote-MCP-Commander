import asyncio
import json
from threading import Event

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from remote_mcp_commander.agent import capabilities, system_ops
from remote_mcp_commander.agent.macos_launchd_control import ControlResult
from remote_mcp_commander.agent.platform_adapter import adapter_for
from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.gateway.approvals import ApprovalStore, launchd_control_target
from remote_mcp_commander.protocol import (
    LaunchdControlBody,
    LaunchdControlRequest,
    LaunchdControlResult,
    LaunchdStatusRequest,
)

_LABEL = "com.example.fixture"


def settings(**kwargs):
    options = dict(
        operation_mode="personal", macos_launchd_read_enabled=True,
        macos_launchd_control_enabled=True,
        macos_launchd_control_services_json=json.dumps([["gui", _LABEL]]),
    )
    options.update(kwargs)
    return Settings(_env_file=None, **options)


def request(**kwargs):
    options = dict(
        request_id="r", label=_LABEL, domain="gui", action="restart",
        expected_state="running", expected_pid=42, approved=True,
    )
    options.update(kwargs)
    return LaunchdControlRequest(**options)


@pytest.mark.asyncio
async def test_agent_control_policy(monkeypatch):
    adapter = adapter_for("Darwin", "posix")
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter)
    monkeypatch.setattr(capabilities, "native_adapter", lambda: adapter)
    monkeypatch.setattr(capabilities.os, "access", lambda *_: True)
    monkeypatch.setattr(capabilities.os, "getuid", lambda: 501, raising=False)
    calls = []

    def control(label, domain, action, **kwargs):
        calls.append((label, domain, action, kwargs))
        return ControlResult(action, "running", 42, "running", 43, "completed", True)

    monkeypatch.setattr(system_ops, "control_launchd", control)
    for disabled in (
        settings(operation_mode="hardened"), settings(macos_launchd_read_enabled=False),
        settings(macos_launchd_control_enabled=False),
        settings(macos_launchd_control_services_json="[]"),
        settings(macos_launchd_control_services_json="{}"),
    ):
        assert "service.control_macos_launchd" not in capabilities.detect_capabilities(
            disabled, [],
        )
        result = await system_ops.launchd_service_control(request(), disabled)
        assert result.outcome == "rejected" and result.dispatched is False
    assert not calls
    assert "service.control_macos_launchd" in capabilities.detect_capabilities(settings(), [])
    result = await system_ops.launchd_service_control(request(), settings())
    assert result.outcome == "completed" and result.final_pid == 43
    assert calls[0][3]["expected_pid"] == 42
    assert calls[0][3]["allowed_services"] == frozenset({("gui", _LABEL)})
    assert (await system_ops.launchd_service_control(
        request(domain="user"), settings(),
    )).error == "not_allowlisted"
    assert len(calls) == 1


@pytest.mark.parametrize("changes", [
    {"approved": False}, {"domain": "system"}, {"action": "stop"},
    {"label": "com.apple.fixture"}, {"expected_pid": None},
    {"expected_pid": True}, {"expected_pid": "42"},
    {"action": "start"}, {"expected_state": "unknown"},
])
def test_invalid_control_request(changes):
    with pytest.raises(ValidationError):
        request(**changes)


@pytest.mark.asyncio
async def test_control_timeout_keeps_read_lock(monkeypatch):
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter_for("Darwin", "posix"))
    entered, release = Event(), Event()

    def control(*args, **kwargs):
        entered.set()
        release.wait(5)
        return ControlResult("restart", "running", 42, "running", 43, "completed", True)

    monkeypatch.setattr(system_ops, "control_launchd", control)
    task = asyncio.create_task(system_ops.launchd_service_control(
        request(), settings(exec_timeout_s=0.25),
    ))
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        result = await task
        assert result.outcome == "uncertain" and result.dispatched is None
        status = await system_ops.launchd_service_status(
            LaunchdStatusRequest(request_id="s", label=_LABEL), settings(),
        )
        assert status.rejected and status.error == "busy"
    finally:
        release.set()
        async with asyncio.timeout(3):
            while system_ops._LAUNCHD_QUERY_LOCK.locked():
                await asyncio.sleep(0.01)
        await task


@pytest.mark.asyncio
async def test_gateway_binding_and_single_use(monkeypatch):
    identifier = "launchd-control-ci"
    store = ApprovalStore()
    sent, audits = [], []

    class Socket:
        async def send_text(self, raw):
            payload = json.loads(raw)
            sent.append(payload)
            reply = LaunchdControlResult(
                request_id=payload["request_id"], label=payload["label"],
                domain=payload["domain"], action=payload["action"],
                initial_state="running", initial_pid=42,
                final_state="running", final_pid=43, outcome="completed", dispatched=True,
            )
            connection.pending[payload["request_id"]].set_result(reply)

    connection = gateway.AgentConnection(
        websocket=Socket(), platform="macOS-15.0-arm64",  # type: ignore[arg-type]
    )
    gateway.connections[identifier] = connection
    connection.capabilities = ["service.control_macos_launchd"]
    monkeypatch.setattr(gateway, "approval_store", lambda: store)
    monkeypatch.setattr(gateway, "audit_required", lambda *a, **kw: audits.append((a, kw)))
    target = launchd_control_target("gui", _LABEL, "restart", "running", 42)
    gateway.validate_approval_target("service.macos_launchd.restart", target)
    assert target != launchd_control_target("gui", _LABEL, "restart", "running", 43)
    assert target != launchd_control_target("user", _LABEL, "restart", "running", 42)
    grant, secret = await store.issue(
        agent_id=identifier, operation="service.macos_launchd.restart", target=target, ttl_s=60,
    )
    body = LaunchdControlBody(
        label=_LABEL, domain="gui", action="restart", expected_state="running",
        expected_pid=42, approval_id=grant.approval_id, approval_secret=secret,
    )
    try:
        for candidate, policy in (
            (body, settings(macos_launchd_control_enabled=False)),
            (body, settings(macos_launchd_control_services_json="[]")),
            (body.model_copy(update={"expected_pid": 43}), settings()),
            (body.model_copy(update={"domain": "user"}), settings(
                macos_launchd_control_services_json=json.dumps([["user", _LABEL]]),
            )),
        ):
            with pytest.raises(HTTPException) as exc:
                await gateway.control_launchd_service(identifier, candidate, policy)
            assert exc.value.status_code == 403
        assert not sent
        result = await gateway.control_launchd_service(identifier, body, settings())
        assert result.outcome == "completed" and len(sent) == 1
        assert sent[0]["approved"] is True and "approval_secret" not in sent[0]
        assert secret not in repr(audits)
        with pytest.raises(HTTPException) as exc:
            await gateway.control_launchd_service(identifier, body, settings())
        assert exc.value.status_code == 403 and len(sent) == 1
        assert not connection.pending
    finally:
        gateway.connections.pop(identifier, None)


def test_completed_result_requires_pid_change():
    with pytest.raises(ValidationError):
        LaunchdControlResult(
            request_id="r", label=_LABEL, domain="gui", action="restart",
            initial_state="running", initial_pid=42, final_state="running", final_pid=42,
            outcome="completed", dispatched=True,
        )
