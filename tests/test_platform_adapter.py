import os
import platform
from pathlib import Path

import pytest

from remote_mcp_commander.agent import capabilities, diagnostics, system_ops
from remote_mcp_commander.agent.platform_adapter import adapter_for, native_adapter
from remote_mcp_commander.config import Settings


@pytest.mark.parametrize(
    ("system", "os_name", "family", "pty", "systemd"),
    [
        ("Linux", "posix", "linux", True, True),
        ("Darwin", "posix", "macos", True, False),
        ("Windows", "nt", "windows", False, False),
        ("FreeBSD", "posix", "other", True, False),
        ("Linux", "nt", "other", False, False),
    ],
)
def test_adapter_selection(system, os_name, family, pty, systemd) -> None:
    adapter = adapter_for(system, os_name)
    assert adapter.family == family
    assert adapter.supports_posix_pty is pty
    assert adapter.supports_systemd is systemd


def test_native_adapter_matches_runtime() -> None:
    assert native_adapter() == adapter_for(platform.system(), os.name)


def test_windows_volume_uses_windows_semantics_on_every_runner() -> None:
    adapter = adapter_for("Windows", "nt")
    assert adapter.system_disk_root(system_root=r"D:\Windows", home=r"C:\Users\me") == "D:\\"
    assert adapter.system_disk_root(system_root="D:relative", home=r"C:\Users\me") == "C:\\"
    with pytest.raises(ValueError, match="system volume"):
        adapter.system_disk_root(system_root="", home="relative")


def test_non_linux_does_not_advertise_systemd(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(capabilities, "native_adapter", lambda: adapter_for("Darwin", "posix"))
    monkeypatch.setattr(capabilities.shutil, "which", lambda *args, **kwargs: "/usr/bin/mock")
    result = capabilities.detect_capabilities(Settings(_env_file=None), [tmp_path])
    assert "service.status" not in result
    assert "service.action" not in result
    assert "service.logs" not in result


@pytest.mark.asyncio
async def test_non_linux_systemd_dispatch_fails_closed(monkeypatch) -> None:
    for module in (diagnostics, system_ops):
        monkeypatch.setattr(module, "native_adapter", lambda: adapter_for("Windows", "nt"))

    def unexpected_lookup(*args, **kwargs):
        raise AssertionError("systemd lookup on unsupported platform")

    monkeypatch.setattr(system_ops.shutil, "which", unexpected_lookup)
    status = await system_ops.service_status("status", "demo.service", timeout_s=1)
    logs = await diagnostics.service_logs(
        "logs", "demo.service", 1, timeout_s=1, max_output_bytes=1024
    )
    action = await system_ops.service_action("action", "demo.service", "start", timeout_s=1)
    assert status.rejected and logs.rejected and action.rejected


def test_windows_never_advertises_posix_pty(monkeypatch) -> None:
    monkeypatch.setattr(capabilities, "native_adapter", lambda: adapter_for("Windows", "nt"))
    monkeypatch.setattr(capabilities, "resolve_pty_executable", lambda *a, **kw: "mock")
    settings = Settings(_env_file=None, pty_allowed_executables="bash")
    assert "command.pty" not in capabilities.detect_capabilities(settings, [])
    discovery = capabilities.discover_commands(settings, "discovery")
    assert discovery.pty_available == []
    assert "bash" in discovery.pty_unavailable
