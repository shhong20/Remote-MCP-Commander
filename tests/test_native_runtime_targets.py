import json

import pytest

from remote_mcp_commander import runtime_lock


@pytest.mark.parametrize("system,machine,tag", [
    ("linux", "x86_64", "linux-x86_64"),
    ("darwin", "arm64", "macosx-11.0-arm64"),
    ("darwin", "x86_64", "macosx-10.9-x86_64"),
    ("darwin", "arm64", "macosx-11.0-universal2"),
    ("windows", "x86_64", "win-amd64"),
])
def test_native_runtime_target(system, machine, tag):
    target = runtime_lock.RuntimeTarget(system=system, machine=machine, platform_tag=tag)
    assert target.system == system and target.machine == machine


@pytest.mark.parametrize("system,machine,tag", [
    ("darwin", "arm64", "macosx-11.0-x86_64"),
    ("darwin", "x86_64", "win-amd64"),
    ("darwin", "arm64", "macosx-11.0-arm64-extra"),
    ("windows", "arm64", "win-arm64"),
    ("windows", "x86_64", "win32"),
    ("linux", "arm64", "linux-aarch64"),
])
def test_incompatible_runtime_target(system, machine, tag):
    with pytest.raises(ValueError):
        runtime_lock.RuntimeTarget(system=system, machine=machine, platform_tag=tag)


def test_windows_probe_normalizes_but_does_not_enable_intake(monkeypatch, capsys):
    payload = {
        "implementation": "cpython", "python_version": "3.11",
        "system": "windows", "machine": "amd64", "platform_tag": "win-amd64",
        "pip_version": "26.2.1",
    }
    monkeypatch.setattr(runtime_lock, "_run", lambda *a, **kw: json.dumps(payload).encode())
    target = runtime_lock.inspect_runtime_target("python")
    assert target.machine == "x86_64"
    with pytest.raises(runtime_lock.RuntimeLockError, match="trust-path"):
        runtime_lock._runtime_target("python")
    assert runtime_lock.main(["target", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["runtime_intake_enabled"] is False


def test_mac_probe_uses_exact_native_tag(monkeypatch):
    payload = {
        "implementation": "cpython", "python_version": "3.11",
        "system": "darwin", "machine": "arm64", "platform_tag": "macosx-11.0-arm64",
        "pip_version": "26.2.1",
    }
    monkeypatch.setattr(runtime_lock, "_run", lambda *a, **kw: json.dumps(payload).encode())
    first = runtime_lock._runtime_target("python")
    payload["platform_tag"] = "macosx-12.0-arm64"
    second = runtime_lock._runtime_target("python")
    assert first != second
