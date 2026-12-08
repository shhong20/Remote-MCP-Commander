import json
import os
import tempfile
from pathlib import Path

import pytest

from remote_mcp_commander import native_agent_launch as launch

_CONFIG = {
    "schema_version": 1,
    "agent_id": "fixture",
    "gateway_ws": "wss://example.invalid/ws/agent/fixture",
}


def test_explicit_settings_ignore_environment_and_dotenv(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(
        "COMMANDER_AGENT_ID=bad\nCOMMANDER_OPERATION_MODE=personal\n"
        "COMMANDER_WINDOWS_SCM_CONTROL_ENABLED=true\n",
        encoding="utf-8",
    )
    for key, value in {
        "COMMANDER_AGENT_ID": "ambient", "COMMANDER_AGENT_TOKEN": "ambient-secret",
        "COMMANDER_OPERATION_MODE": "personal", "COMMANDER_ALLOWED_ROOTS_JSON": '["/"]',
        "COMMANDER_WINDOWS_SCM_CONTROL_ENABLED": "true",
        "COMMANDER_ALLOWED_EXECUTABLES": "untrusted",
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(launch, "_read_private_config", lambda _: json.dumps(_CONFIG).encode())
    credential = tmp_path / "agent-token"

    def token(path):
        assert path == credential
        return "fixture-credential-not-real"

    monkeypatch.setattr(launch, "read_token", token)
    settings = launch.load_native_agent_settings(tmp_path / "agent.json")
    assert settings.agent_id == "fixture" and settings.gateway_ws == _CONFIG["gateway_ws"]
    assert settings.operation_mode == "hardened"
    assert settings.agent_token == "" and settings.native_credential_storage_enabled
    assert not settings.executable_allowlist and not settings.allowed_roots
    assert not settings.windows_scm_control_enabled
    result = launch.check_config(tmp_path / "agent.json")
    assert result["ok"] and not result["activation_ready"] and not result["activated"]
    assert "credential-not-real" not in repr(result)


@pytest.mark.parametrize("raw", [
    b'{"schema_version":1,"schema_version":1}',
    b'{"schema_version":2,"agent_id":"fixture","gateway_ws":"wss://x/ws/agent/fixture"}',
    b'{"schema_version":1,"agent_id":"fixture","gateway_ws":"wss://x/ws/agent/fixture",'
    b'"agent_token":"inline-secret"}',
    b'{"schema_version":1,"agent_id":"fixture","gateway_ws":"ws://x/ws/agent/fixture"}',
    b'{"schema_version":true,"agent_id":"fixture","gateway_ws":"wss://x/ws/agent/fixture"}',
])
def test_bad_schema_rejected_before_token(tmp_path, monkeypatch, raw):
    monkeypatch.setattr(launch, "_read_private_config", lambda _: raw)

    def unexpected(*args):
        pytest.fail("credential must not be read")

    monkeypatch.setattr(launch, "read_token", unexpected)
    result = launch.check_config(tmp_path / "agent.json")
    assert not result["ok"] and not result["activated"]
    assert "inline-secret" not in repr(result)


@pytest.mark.skipif(os.name != "posix", reason="POSIX native configuration read")
def test_private_config_read():
    if os.getuid() == 0:
        pytest.skip("ordinary user required")
    with tempfile.TemporaryDirectory(dir=Path.home()) as raw:
        config = Path(raw) / "agent.json"
        data = json.dumps(_CONFIG).encode()
        config.write_bytes(data)
        config.chmod(0o600)
        assert launch._read_private_config(config) == data
        config.chmod(0o644)
        with pytest.raises(PermissionError):
            launch._read_private_config(config)
