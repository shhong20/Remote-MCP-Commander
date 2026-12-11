import json

import httpx
import pytest
from fastapi import HTTPException

from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.protocol import CommandResult, ExecuteBody


class FakeWebSocket:
    async def send_text(self, raw: str) -> None:
        payload = json.loads(raw)
        connection = gateway.connections["server-01"]
        future = connection.pending[payload["request_id"]]
        future.set_result(
            CommandResult(request_id=payload["request_id"], returncode=0, stdout="ok")
        )


@pytest.mark.asyncio
async def test_command_audit_does_not_log_argument_values(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple[str, dict[str, object]]] = []
    monkeypatch.setattr(gateway, "audit", lambda event, **fields: events.append((event, fields)))
    gateway.connections["server-01"] = gateway.AgentConnection(websocket=FakeWebSocket())
    settings = Settings(
        agent_token="agent-placeholder-value",
        control_token="control-placeholder-value",
    )
    try:
        await gateway.execute(
            "server-01",
            ExecuteBody(argv=["echo", "sensitive-argument"]),
            settings,
        )
    finally:
        gateway.connections.pop("server-01", None)

    requested = next(fields for event, fields in events if event == "command_requested")
    assert requested["executable"] == "echo"
    assert requested["argc"] == 2
    assert "argv" not in requested
    assert "sensitive-argument" not in str(requested)


@pytest.mark.asyncio
async def test_command_env_audit_logs_keys_not_values(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple[str, dict[str, object]]] = []
    monkeypatch.setattr(gateway, "audit", lambda event, **fields: events.append((event, fields)))
    connection = gateway.AgentConnection(websocket=FakeWebSocket())
    connection.capabilities = ["command.env"]
    gateway.connections["server-01"] = connection
    settings = Settings(
        agent_token="agent-placeholder-value",
        control_token="control-placeholder-value",
        operation_mode="personal",
    )
    try:
        await gateway.execute(
            "server-01",
            ExecuteBody(argv=["echo", "ok"], env={"DEMO_TOKEN": "do-not-log-this-value"}),
            settings,
        )
    finally:
        gateway.connections.pop("server-01", None)

    requested = next(fields for event, fields in events if event == "command_requested")
    assert requested["env_keys"] == ["DEMO_TOKEN"]
    assert "do-not-log-this-value" not in str(requested)


@pytest.mark.asyncio
async def test_command_env_requires_agent_capability() -> None:
    gateway.connections["server-01"] = gateway.AgentConnection(websocket=FakeWebSocket())
    settings = Settings(
        agent_token="agent-placeholder-value",
        control_token="control-placeholder-value",
        operation_mode="personal",
    )
    try:
        with pytest.raises(HTTPException) as exc_info:
            await gateway.execute(
                "server-01",
                ExecuteBody(argv=["echo", "ok"], env={"DEMO": "1"}),
                settings,
            )
        assert getattr(exc_info.value, "status_code", None) == 409
    finally:
        gateway.connections.pop("server-01", None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("connected", "policy", "body", "status", "stage"),
    [
        (False, "{}", ExecuteBody(argv=["echo", "private-value"]), 404, "agent_connection"),
        (
            True, '{"server-01":["hostname"]}',
            ExecuteBody(argv=["echo", "private-value"]), 403, "command_policy",
        ),
        (
            True, "{}",
            ExecuteBody(argv=["echo", "private-value"], cwd="/private-fixture"),
            409, "agent_capability",
        ),
        (
            True, "{}",
            ExecuteBody(argv=["echo", "private-value"], env={"DEMO": "private-value"}),
            409, "agent_capability",
        ),
        (
            True, "{}",
            ExecuteBody(argv=["echo", "private-value"], timeout_s=1),
            409, "agent_capability",
        ),
    ],
)
async def test_command_preflight_failure_audit(
    monkeypatch: pytest.MonkeyPatch,
    connected: bool,
    policy: str,
    body: ExecuteBody,
    status: int,
    stage: str,
) -> None:
    events: list[tuple[str, dict[str, object]]] = []
    monkeypatch.setattr(gateway, "audit", lambda event, **fields: events.append((event, fields)))
    connection = gateway.AgentConnection(websocket=FakeWebSocket())
    if connected:
        monkeypatch.setitem(gateway.connections, "server-01", connection)
    else:
        monkeypatch.delitem(gateway.connections, "server-01", raising=False)
    settings = Settings(
        agent_token="agent-placeholder-value",
        control_token="control-placeholder-value",
        operation_mode="personal",
        agent_policies_json=policy,
    )
    with pytest.raises(HTTPException) as exc_info:
        await gateway.execute("server-01", body, settings)
    assert exc_info.value.status_code == status
    failures = [fields for event, fields in events if event == "command_preflight_failed"]
    assert len(failures) == 1
    fields = failures[0]
    assert set(fields) == {"agent_id", "request_id", "stage", "status_code"}
    assert fields["agent_id"] == "server-01"
    assert fields["stage"] == stage
    assert fields["status_code"] == status
    assert len(str(fields["request_id"])) == 32
    assert exc_info.value.headers == {"X-Commander-Request-ID": fields["request_id"]}
    assert "private-value" not in str(events)
    assert "/private-fixture" not in str(events)
    assert not connection.pending
    assert not any(event in {"command_requested", "command_completed"} for event, _ in events)
    assert any(event == "command_denied" for event, _ in events) is (status == 403)


@pytest.mark.asyncio
async def test_command_preflight_correlation_over_http(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple[str, dict[str, object]]] = []
    monkeypatch.setattr(gateway, "audit", lambda event, **fields: events.append((event, fields)))
    monkeypatch.delitem(gateway.connections, "server-01", raising=False)
    settings = Settings(
        agent_token="agent-placeholder-value",
        control_token="control-placeholder-value",
    )
    monkeypatch.setitem(gateway.app.dependency_overrides, gateway.get_settings, lambda: settings)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=gateway.app), base_url="http://fixture",
    ) as client:
        response = await client.post(
            "/api/v1/agents/server-01/execute",
            headers={"Authorization": f"Bearer {settings.control_token}"},
            json={"argv": ["echo", "private-fixture"]},
        )
    assert response.status_code == 404
    assert response.json() == {"detail": "agent not connected"}
    failures = [fields for event, fields in events if event == "command_preflight_failed"]
    assert len(failures) == 1
    assert response.headers["X-Commander-Request-ID"] == failures[0]["request_id"]
    assert "private-fixture" not in str(events)
