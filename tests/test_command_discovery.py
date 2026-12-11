from remote_mcp_commander.agent import capabilities
from remote_mcp_commander.config import Settings


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "agent_token": "agent-placeholder-value",
        "control_token": "control-placeholder-value",
        "operation_mode": "personal",
    }
    values.update(overrides)
    return Settings(**values)


def test_command_discovery_returns_names_without_resolved_paths(monkeypatch) -> None:
    monkeypatch.setattr(
        capabilities,
        "resolve_generic_executable",
        lambda name, search_path=None: f"/usr/bin/{name}" if name in {"bash", "git"} else None,
    )
    monkeypatch.setattr(
        capabilities,
        "resolve_pty_executable",
        lambda name, search_path=None: f"/usr/bin/{name}" if name == "bash" else None,
    )
    result = capabilities.discover_commands(make_settings(), "req")
    assert result.operation_mode == "personal"
    assert {"bash", "git"}.issubset(result.generic_available)
    assert "rg" in result.generic_unavailable
    assert result.pty_available == ["bash"]
    assert all("/" not in name for name in result.generic_available + result.pty_available)


def test_command_discovery_includes_configured_personal_profile(monkeypatch) -> None:
    monkeypatch.setattr(
        capabilities,
        "resolve_generic_executable",
        lambda name, search_path=None: f"/opt/bin/{name}" if name == "uv" else None,
    )
    monkeypatch.setattr(capabilities, "resolve_pty_executable", lambda *args, **kwargs: None)
    result = capabilities.discover_commands(
        make_settings(allowed_executables="uv"), "req-custom"
    )
    assert "uv" in result.generic_available


def test_hardened_command_discovery_does_not_widen_from_configured_profile(monkeypatch) -> None:
    monkeypatch.setattr(
        capabilities,
        "resolve_generic_executable",
        lambda name, search_path=None: f"/opt/bin/{name}",
    )
    monkeypatch.setattr(capabilities, "resolve_pty_executable", lambda *args, **kwargs: None)
    result = capabilities.discover_commands(
        make_settings(operation_mode="hardened", allowed_executables="echo,uv"),
        "req-hardened",
    )
    assert "echo" in result.generic_available
    assert "uv" not in result.generic_available


def test_development_diagnostics_distinguish_unresolved_and_unregistered(monkeypatch):
    seen = []
    def resolve(name, settings):
        seen.append(name)
        return "/usr/bin/python3" if name == "python3" else None

    monkeypatch.setattr(capabilities, "_resolve_configured_command", resolve)
    monkeypatch.setattr(capabilities, "resolve_pty_executable", lambda *args, **kw: None)
    result = capabilities.discover_commands(make_settings(), "dev")
    assert result.generic_diagnostics == {
        "conda": "not_registered",
        "python": "configured_unresolved",
        "python3": "available",
        "pytest": "configured_unresolved",
        "ollama": "not_registered",
        "nvidia-smi": "configured_unresolved",
    }
    assert "ollama" not in seen
    assert "conda" not in seen
    assert "/usr/bin" not in result.model_dump_json()


def test_development_diagnostics_preserve_hardened_policy(monkeypatch):
    seen = []
    def resolve(name, settings):
        seen.append(name)
        return None

    monkeypatch.setattr(capabilities, "_resolve_configured_command", resolve)
    monkeypatch.setattr(capabilities, "resolve_pty_executable", lambda *args, **kw: None)
    settings = make_settings(operation_mode="hardened", allowed_executables="echo,python,ollama")
    result = capabilities.discover_commands(settings, "dev-hardened")
    assert set(result.generic_diagnostics.values()) == {"not_permitted_by_mode"}
    assert seen == ["echo"]
    assert not result.generic_available
