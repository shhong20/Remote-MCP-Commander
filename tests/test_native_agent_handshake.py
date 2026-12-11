import json
import ssl
from types import SimpleNamespace

import pytest

from remote_mcp_commander import native_agent_handshake as diagnostic
from remote_mcp_commander.native_agent_launch import IsolatedAgentSettings


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["ping_request", "command_request", "file_read_request"])
async def test_handshake_only_never_dispatches_operations(tmp_path, monkeypatch, kind):
    settings = IsolatedAgentSettings(
        agent_id="fixture", gateway_ws="wss://fixture.invalid/ws/agent/fixture",
        native_credential_storage_enabled=True, allowed_executables="", allowed_roots_json="[]",
    )
    monkeypatch.setattr(diagnostic, "load_native_agent_settings", lambda _: settings)
    monkeypatch.setattr(
        IsolatedAgentSettings, "load_agent_token", lambda _: "fixture-test-credential",
    )
    monkeypatch.setenv("HTTPS_PROXY", "http://untrusted.invalid:8080")
    events = []

    class Connection:
        async def send(self, raw):
            events.append(json.loads(raw))

        async def recv(self):
            return json.dumps({"type": kind, "request_id": "fixture"})

        async def close(self, **kwargs):
            events.append(kwargs)

    class Context:
        async def __aenter__(self):
            return Connection()

        async def __aexit__(self, *args):
            return False

    def connect(url, **kwargs):
        assert url == settings.gateway_ws
        assert kwargs["proxy"] is None
        assert kwargs["ssl"].verify_mode == ssl.CERT_REQUIRED
        assert kwargs["ssl"].check_hostname
        assert kwargs["additional_headers"] == {"Authorization": "Bearer fixture-test-credential"}
        return Context()

    monkeypatch.setattr(diagnostic, "DirectWebSocket", connect)
    result = await diagnostic.check_native_agent_handshake(tmp_path / "agent.json")
    assert result["ok"] == (kind == "ping_request")
    assert not result["activated"]
    assert events[0]["type"] == "hello" and events[0]["capabilities"] == []
    if kind == "ping_request":
        assert events[1] == {"type": "ping_result", "request_id": "fixture"}
    else:
        assert events[1]["code"] == 1008
    assert len(events) == 2
    assert "fixture-test-credential" not in repr(result)


@pytest.mark.asyncio
async def test_invalid_configuration_never_connects(tmp_path, monkeypatch):
    def reject(_):
        raise PermissionError("private configuration detail")

    def unexpected(*args, **kwargs):
        pytest.fail("network must not be used")

    monkeypatch.setattr(diagnostic, "load_native_agent_settings", reject)
    monkeypatch.setattr(diagnostic, "websockets", SimpleNamespace(connect=unexpected,
                        WebSocketException=RuntimeError))
    result = await diagnostic.check_native_agent_handshake(tmp_path / "agent.json")
    assert not result["ok"] and not result["activated"]
    assert "private configuration detail" not in repr(result)


def test_native_connection_never_follows_redirect():
    from websockets.datastructures import Headers
    from websockets.exceptions import InvalidStatus
    from websockets.http11 import Response

    redirect = InvalidStatus(Response(
        302, "Found", Headers({"Location": "wss://other.invalid/ws/agent/fixture"}),
    ))
    connection = diagnostic.DirectWebSocket("wss://fixture.invalid/ws/agent/fixture")
    assert connection.process_redirect(redirect) is redirect
