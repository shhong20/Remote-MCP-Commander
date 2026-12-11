import httpx
import pytest
from mcp import Client

from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway.client import GatewayAPIError, GatewayClient
from remote_mcp_commander.mcp_server import build_mcp, execute_many_commands
from remote_mcp_commander.protocol import BatchCommandSpec, CommandResult


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "code", "rejected", "unknown"),
    [
        (401, "gateway_authentication_failed", True, False),
        (403, "gateway_policy_denied", True, False),
        (404, "gateway_agent_unavailable", True, False),
        (409, "gateway_capability_unavailable", True, False),
        (422, "gateway_invalid_request", True, False),
        (502, "gateway_response_invalid", False, True),
        (503, "gateway_unavailable", False, True),
        (504, "gateway_timeout", False, True),
        (500, "gateway_request_failed", False, True),
    ],
)
async def test_single_command_returns_structured_gateway_failure(
    monkeypatch, status, code, rejected, unknown,
):
    async def execute(self, agent_id, argv, **kwargs):
        raise GatewayAPIError(status, "private fixture detail")

    monkeypatch.setattr(GatewayClient, "execute", execute)
    async with Client(build_mcp(Settings(
        agent_token="agent-placeholder-value",
        control_token="control-placeholder-value",
        mcp_transport="stdio",
    ))) as client:
        response = await client.call_tool(
            "execute", {"agent_id": "fixture", "argv": ["echo", "ok"]},
        )
    assert not response.is_error
    result = CommandResult.model_validate(response.structured_content)
    assert result.error_code == code
    assert result.error_source == "gateway"
    assert result.gateway_status_code == status
    assert result.rejected is rejected
    assert result.execution_outcome_unknown is unknown
    assert result.returncode is None
    assert "private fixture detail" not in result.model_dump_json()


@pytest.mark.asyncio
async def test_batch_transport_failure_isolated_and_outcome_unknown(monkeypatch):
    async def execute(self, agent_id, argv, **kwargs):
        if argv[-1] == "timeout":
            raise httpx.ReadTimeout("private fixture URL")
        return CommandResult(request_id="ok", returncode=0, stdout="ok")

    monkeypatch.setattr(GatewayClient, "execute", execute)
    result = await execute_many_commands(
        Settings(), "fixture",
        [BatchCommandSpec(argv=["echo", "timeout"]), BatchCommandSpec(argv=["echo", "ok"])],
        max_concurrency=2,
    )
    failed, success = result.results
    assert failed.result is None
    assert failed.failure.error_code == "transport_timeout"
    assert failed.failure.error_source == "transport"
    assert failed.failure.execution_outcome_unknown
    assert "private fixture URL" not in result.model_dump_json()
    assert success.result.returncode == 0


@pytest.mark.asyncio
async def test_gateway_nonobject_error_body_preserves_status():
    def handler(request):
        return httpx.Response(403, json=["unexpected", "private fixture"])
    client = GatewayClient(Settings(), transport=httpx.MockTransport(handler))
    with pytest.raises(GatewayAPIError) as exc:
        await client.execute("fixture", ["echo", "ok"])
    assert exc.value.status_code == 403
    assert exc.value.detail == "gateway error"
