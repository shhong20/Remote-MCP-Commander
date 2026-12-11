import json

import pytest

from remote_mcp_commander import native_agent_foreground as foreground
from remote_mcp_commander.native_agent_launch import IsolatedAgentSettings


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["command_request", "file_read_request", "service_action_request"])
async def test_reject_other_operations(tmp_path, monkeypatch, kind):
    settings = IsolatedAgentSettings(
        agent_id="native-ci-test", gateway_ws="wss://127.0.0.1:12345/ws/agent/native-ci-test",
    )
    monkeypatch.setattr(foreground, "load_native_agent_settings", lambda _: settings)
    monkeypatch.setattr(IsolatedAgentSettings, "load_agent_token", lambda _: "fixture-token")
    sent = []

    class Connection:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def send(self, raw):
            sent.append(json.loads(raw))

        async def recv(self):
            return json.dumps({"type": kind, "request_id": "test"})

        async def close(self, **kwargs):
            sent.append(kwargs)

    monkeypatch.setattr(foreground, "connect_native", lambda *args: Connection())
    result = await foreground.run_foreground_check(tmp_path / "agent.json")
    assert not result["ok"] and not result["activated"]
    assert len(sent) == 2 and sent[-1]["code"] == 1008


@pytest.mark.asyncio
@pytest.mark.parametrize("host,agent", [
    ("example.invalid", "native-ci-test"), ("127.0.0.1", "production"),
])
async def test_non_fixture_identity_never_connects(tmp_path, monkeypatch, host, agent):
    settings = IsolatedAgentSettings(
        agent_id=agent, gateway_ws=f"wss://{host}/ws/agent/{agent}",
    )
    monkeypatch.setattr(foreground, "load_native_agent_settings", lambda _: settings)

    def unexpected(*args):
        pytest.fail("non-fixture connection")

    monkeypatch.setattr(foreground, "connect_native", unexpected)
    assert not (await foreground.run_foreground_check(tmp_path / "agent.json"))["ok"]
