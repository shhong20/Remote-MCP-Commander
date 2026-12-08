import json

import pytest
from fastapi import HTTPException

from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.protocol import WindowsServiceListBody, WindowsServiceListResult


@pytest.mark.asyncio
async def test_gateway_scm_list_policy_and_response_bounds(monkeypatch) -> None:
    sent = []
    identifier = "scm-ci"

    class Socket:
        async def send_text(self, raw: str) -> None:
            payload = json.loads(raw)
            sent.append(payload)
            reply = WindowsServiceListResult(
                request_id=payload["request_id"],
                services=[
                    {"name": "Example", "state": "running", "service_type": 32},
                ],
            )
            connection.pending[payload["request_id"]].set_result(reply)

    connection = gateway.AgentConnection(
        websocket=Socket(), platform="Windows-11",  # type: ignore[arg-type]
    )
    gateway.connections[identifier] = connection
    monkeypatch.setattr(gateway, "audit", lambda *args, **kwargs: None)
    enabled = Settings(_env_file=None, operation_mode="personal", windows_scm_read_enabled=True)
    body = WindowsServiceListBody(limit=1)
    try:
        with pytest.raises(HTTPException) as exc:
            await gateway.get_windows_services(
                identifier, body, enabled.model_copy(update={"windows_scm_read_enabled": False}),
            )
        assert exc.value.status_code == 403
        with pytest.raises(HTTPException) as exc:
            await gateway.get_windows_services(identifier, body, enabled)
        assert exc.value.status_code == 409
        connection.capabilities = ["service.list_windows_scm"]
        connection.platform = "Linux"
        with pytest.raises(HTTPException) as exc:
            await gateway.get_windows_services(identifier, body, enabled)
        assert exc.value.status_code == 409
        assert not sent
        connection.platform = "Windows-11"
        result = await gateway.get_windows_services(identifier, body, enabled)
        assert result.services[0].name == "Example" and len(sent) == 1
        assert sent[0]["limit"] == 1 and not connection.pending
    finally:
        gateway.connections.pop(identifier, None)
