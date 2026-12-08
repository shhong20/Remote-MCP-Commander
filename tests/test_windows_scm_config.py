import ctypes
import os

import pytest

from remote_mcp_commander.agent import capabilities, system_ops, windows_scm
from remote_mcp_commander.agent.platform_adapter import adapter_for
from remote_mcp_commander.config import Settings


def _buffer():
    buffer = ctypes.create_string_buffer(8192)
    config = windows_scm._QueryServiceConfig.from_buffer(buffer)
    config.dwServiceType = 32
    config.dwStartType = 2
    config.dwErrorControl = 1
    offset = ctypes.sizeof(config)
    for field, value in (
        ("lpBinaryPathName", 'C:\\service.exe --secret=private-token\x00'),
        ("lpServiceStartName", "DOMAIN\\private-account\x00"),
        ("lpDependencies", "RpcSs\x00+Network\x00\x00"),
    ):
        raw = value.encode("utf-16-le")
        ctypes.memmove(ctypes.addressof(buffer) + offset, raw, len(raw))
        setattr(config, field, ctypes.addressof(buffer) + offset)
        offset += len(raw)
    return buffer, config


def test_projection_redacts_private_config_and_keeps_dependencies() -> None:
    buffer, config = _buffer()
    result = windows_scm._project_config(buffer, "Demo", True)
    assert result.start_type == "automatic" and result.delayed_auto_start is True
    assert result.dependencies == ("RpcSs", "+Network")
    assert result.binary_configured and result.account_type == "custom"
    assert "private" not in repr(result)
    config.dwStartType = 3
    assert windows_scm._project_config(buffer, "Demo", True).delayed_auto_start is None


@pytest.mark.parametrize("offset", [0, 1, 8192, 8193])
def test_rejects_invalid_configuration_pointers(offset) -> None:
    buffer, config = _buffer()
    config.lpDependencies = ctypes.addressof(buffer) + offset
    with pytest.raises(ValueError):
        windows_scm._project_config(buffer, "Demo", None)


@pytest.mark.asyncio
async def test_config_requires_explicit_enable_and_sanitizes_response(monkeypatch) -> None:
    adapter = adapter_for("Windows", "nt")
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter)
    monkeypatch.setattr(capabilities, "native_adapter", lambda: adapter)
    buffer, _ = _buffer()
    monkeypatch.setattr(
        system_ops, "query_service_configuration",
        lambda name: windows_scm._project_config(buffer, name, False),
    )
    assert (await system_ops.windows_service_config("r", "Demo", 1)).rejected
    result = await system_ops.windows_service_config("r", "Demo", 1, enabled=True)
    assert not result.rejected and result.configuration.account_type == "custom"
    assert "private" not in result.model_dump_json()
    for mode, read, config in [
        ("hardened", True, True), ("personal", False, True),
        ("personal", True, False), ("personal", True, True),
    ]:
        settings = Settings(
            _env_file=None, operation_mode=mode, windows_scm_read_enabled=read,
            windows_scm_config_enabled=config,
        )
        caps = capabilities.detect_capabilities(settings, [])
        assert ("service.config_windows_scm" in caps) == (mode == "personal" and read and config)
        assert "service.action" not in caps


@pytest.mark.skipif(os.name != "nt", reason="native SCM configuration")
def test_real_eventlog_configuration() -> None:
    result = windows_scm.query_service_configuration("EventLog")
    assert result.name == "EventLog" and result.binary_configured
    assert result.start_type in {"automatic", "manual", "disabled"}
    with pytest.raises(OSError) as exc:
        windows_scm.query_service_configuration("RemoteMcpCommanderMissingConfig_8b43ed")
    assert exc.value.winerror == 1060
