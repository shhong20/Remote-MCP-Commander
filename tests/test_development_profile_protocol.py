import json
import os

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from remote_mcp_commander.agent import development_profile_protocol as profile_protocol
from remote_mcp_commander.agent.development_profile_protocol import handle_profile_readiness
from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.protocol import (
    ProfileReadinessBody,
    ProfileReadinessRequest,
    ProfileReadinessResult,
)


@pytest.mark.parametrize("extra", [{"argv": ["echo"]}, {"prefix": "/tmp"}, {"cwd": "/tmp"}])
def test_no_execution_context(extra):
    with pytest.raises(ValidationError):
        ProfileReadinessBody(profile_id="research", tool="python", **extra)


def test_invalid_evidence_rejected():
    with pytest.raises(ValidationError):
        ProfileReadinessResult(
            request_id="a" * 32, agent_id="fixture", profile_id="research",
            tool="python", state="denied", snapshot_sha256="b" * 64,
        )


def test_agent_default_denial():
    request = ProfileReadinessRequest(
        request_id="a" * 32, agent_id="fixture", profile_id="research", tool="python",
    )
    s = Settings(_env_file=None, agent_id="fixture", operation_mode="personal")
    reply = handle_profile_readiness(request, s)
    assert reply.state == "denied"
    assert reply.snapshot_sha256 is None


def settings():
    return Settings(
        _env_file=None, operation_mode="personal",
        development_profile_readiness_enabled=True,
        development_execution_gateway_profiles_json='{"fixture":{"research":["python"]}}',
    )


@pytest.mark.asyncio
async def test_legacy_agent_capability_missing(monkeypatch):
    connection = gateway.AgentConnection(websocket=None)
    monkeypatch.setitem(gateway.connections, "fixture", connection)
    with pytest.raises(HTTPException) as error:
        await gateway.get_profile_readiness(
            "fixture", ProfileReadinessBody(profile_id="research", tool="python"), settings(),
        )
    assert error.value.status_code == 409
    assert connection.pending == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("field,value", [
    ("agent_id", "wrong"), ("profile_id", "wrong"), ("tool", "pytest"),
    ("request_id", "b" * 32),
])
async def test_mismatched_reply_rejected(monkeypatch, field, value):
    class Peer:
        async def send_text(self, raw):
            payload = json.loads(raw)
            request_id = payload.pop("request_id")
            payload.pop("type")
            payload.update(request_id=request_id, state="metadata_ready", snapshot_sha256="a" * 64)
            payload[field] = value
            reply = ProfileReadinessResult(**payload)
            connection.pending[request_id].set_result(reply)

    connection = gateway.AgentConnection(websocket=Peer())
    connection.capabilities = ["diagnostics.profile_readiness"]
    monkeypatch.setitem(gateway.connections, "fixture", connection)
    with pytest.raises(HTTPException) as error:
        await gateway.get_profile_readiness(
            "fixture", ProfileReadinessBody(profile_id="research", tool="python"), settings(),
        )
    assert error.value.status_code == 502
    assert connection.pending == {}


@pytest.mark.skipif(os.name != "posix" or not hasattr(os, "O_PATH"), reason="Linux metadata")
@pytest.mark.parametrize("in_path,expected", [(True, "match"), (False, "unresolved")])
def test_lookup_state_does_not_modify_path(tmp_path, monkeypatch, in_path, expected):
    root = tmp_path.resolve() / "env"
    (root / "bin").mkdir(parents=True, mode=0o700)
    root.chmod(0o700)
    binary = root / "bin/python"
    binary.write_bytes(b"inert fixture")
    binary.chmod(0o700)
    s = Settings(
        _env_file=None, agent_id="fixture", operation_mode="personal",
        allowed_roots_json=json.dumps([str(root)]),
        development_execution_profiles_json=json.dumps({
            "research": {"prefix": str(root), "tools": ["python"]},
        }),
        development_profile_readiness_enabled=True,
    )
    path = str(root / ("bin" if in_path else "missing"))
    monkeypatch.setenv("PATH", path)
    request = ProfileReadinessRequest(
        request_id="a" * 32, agent_id="fixture", profile_id="research", tool="python",
    )
    report = profile_protocol.handle_profile_readiness(request, s)
    assert report.state == "metadata_ready"
    assert report.python_lookup == expected
    assert os.environ["PATH"] == path


@pytest.mark.asyncio
async def test_revocation_while_request_pending(monkeypatch):
    s = settings()

    class Peer:
        async def send_text(self, raw):
            payload = json.loads(raw)
            payload["type"] = "profile_readiness_result"
            payload.update(state="metadata_ready", snapshot_sha256="a" * 64)
            s.development_profile_readiness_enabled = False
            reply = ProfileReadinessResult(**payload)
            connection.pending[reply.request_id].set_result(reply)

    connection = gateway.AgentConnection(websocket=Peer())
    connection.capabilities = ["diagnostics.profile_readiness"]
    monkeypatch.setitem(gateway.connections, "fixture", connection)
    with pytest.raises(HTTPException) as error:
        await gateway.get_profile_readiness(
            "fixture", ProfileReadinessBody(profile_id="research", tool="python"), s,
        )
    assert error.value.status_code == 403
    assert connection.pending == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [OSError("private-path"), RuntimeError("private-detail")])
async def test_required_audit_failure_returns_safe_error(monkeypatch, failure):
    class Peer:
        async def send_text(self, raw):
            payload = json.loads(raw)
            payload["type"] = "profile_readiness_result"
            payload.update(state="metadata_ready", snapshot_sha256="a" * 64)
            reply = ProfileReadinessResult(**payload)
            connection.pending[reply.request_id].set_result(reply)

    def fail_audit(*args, **kwargs):
        raise failure

    connection = gateway.AgentConnection(websocket=Peer())
    connection.capabilities = ["diagnostics.profile_readiness"]
    monkeypatch.setitem(gateway.connections, "fixture", connection)
    monkeypatch.setattr(gateway, "audit_required", fail_audit)
    with pytest.raises(HTTPException) as error:
        await gateway.get_profile_readiness(
            "fixture", ProfileReadinessBody(profile_id="research", tool="python"), settings(),
        )
    assert error.value.status_code == 503
    assert error.value.detail == "profile readiness audit unavailable"
    assert connection.pending == {}
