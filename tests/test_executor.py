import pytest

from remote_mcp_commander.agent.executor import execute_argv


@pytest.mark.asyncio
async def test_rejects_safe_executable_not_in_operator_allowlist() -> None:
    result = await execute_argv(
        "req-1",
        ["hostname"],
        allowlist={"echo"},
        timeout_s=1,
        max_output_bytes=1024,
    )
    assert result.rejected is True
    assert result.returncode is None
    assert "not allowed" in (result.error or "")
    assert result.error_code == "profile_not_allowed"


@pytest.mark.asyncio
async def test_executes_profiled_binary_without_shell() -> None:
    result = await execute_argv(
        "req-2",
        ["echo", "ok"],
        allowlist={"echo"},
        timeout_s=2,
        max_output_bytes=1024,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == "ok"
    assert result.rejected is False


@pytest.mark.asyncio
async def test_truncates_output() -> None:
    result = await execute_argv(
        "req-3",
        ["echo", "x" * 100],
        allowlist={"echo"},
        timeout_s=2,
        max_output_bytes=10,
    )
    assert result.returncode == 0
    assert len(result.stdout.encode()) <= 10
    assert result.stdout_truncated is True


@pytest.mark.asyncio
async def test_generic_execute_rejects_unprofiled_interpreter_even_if_allowlisted() -> None:
    result = await execute_argv(
        "req-4",
        ["python3", "-c", "print('unsafe')"],
        allowlist={"python3"},
        timeout_s=2,
        max_output_bytes=1024,
    )
    assert result.rejected is True
    assert "no safe generic profile" in (result.error or "")
    assert result.error_code == "policy_rejected"


@pytest.mark.asyncio
async def test_generic_hostname_rejects_mutating_arguments() -> None:
    result = await execute_argv(
        "req-5",
        ["hostname", "new-hostname"],
        allowlist={"hostname"},
        timeout_s=2,
        max_output_bytes=1024,
    )
    assert result.rejected is True
    assert "arguments are not permitted" in (result.error or "")


@pytest.mark.asyncio
async def test_generic_execute_rejects_absolute_path_alias(tmp_path) -> None:
    fake = tmp_path / "uptime"
    fake.write_text("#!/bin/sh\necho hijacked\n")
    fake.chmod(0o755)
    result = await execute_argv(
        "req-6",
        [str(fake)],
        allowlist={"uptime"},
        timeout_s=2,
        max_output_bytes=1024,
        exec_search_path=str(tmp_path),
    )
    assert result.rejected is True
    assert "bare name" in (result.error or "")


@pytest.mark.asyncio
async def test_generic_execute_uses_explicit_trusted_search_path(tmp_path) -> None:
    fake = tmp_path / "echo"
    fake.write_text("#!/bin/sh\nprintf 'trusted-test\n'\n")
    fake.chmod(0o755)
    result = await execute_argv(
        "req-7",
        ["echo", "ignored-by-fake"],
        allowlist={"echo"},
        timeout_s=2,
        max_output_bytes=1024,
        exec_search_path=str(tmp_path),
    )
    assert result.returncode == 0
    assert result.stdout.strip() == "trusted-test"


@pytest.mark.asyncio
async def test_personal_execute_timeout_returns_after_process_group_termination() -> None:
    result = await execute_argv(
        "req-timeout",
        ["bash", "-lc", "sleep 30 & wait"],
        allowlist={"bash"},
        timeout_s=0.1,
        max_output_bytes=1024,
        policy_mode="personal",
    )
    assert result.timed_out is True
    assert result.returncode is not None
    assert result.error == "execution timed out"
    assert result.error_code == "execution_timeout"


@pytest.mark.asyncio
async def test_registered_profile_unresolved_has_distinct_error(monkeypatch):
    monkeypatch.setattr(
        "remote_mcp_commander.agent.executor.resolve_generic_executable",
        lambda *args, **kwargs: None,
    )
    result = await execute_argv(
        "req-unresolved", ["echo"], allowlist={"echo"},
        timeout_s=1, max_output_bytes=1024,
    )
    assert result.rejected
    assert result.error_code == "profile_unresolved"


@pytest.mark.asyncio
@pytest.mark.parametrize(("options", "detail"), [
    ({"cwd": "relative"}, "working_directory_invalid"),
    ({"env_overrides": {"FIXTURE": "value"}}, "environment_invalid"),
])
async def test_context_error_detail_without_launch(monkeypatch, options, detail):
    from remote_mcp_commander.agent import executor

    def forbidden(*args, **kwargs):
        pytest.fail("invalid execution context must not launch")

    monkeypatch.setattr(executor.asyncio, "create_subprocess_exec", forbidden)
    result = await execute_argv(
        "req-context", ["echo", "ok"], allowlist={"echo"},
        timeout_s=1, max_output_bytes=1024, **options,
    )
    assert result.rejected
    assert result.error_code == "invalid_execution_context"
    assert result.error_detail_code == detail
    assert result.returncode is None


def test_legacy_command_result_has_no_error_detail():
    from remote_mcp_commander.protocol import CommandResult

    result = CommandResult.model_validate({
        "request_id": "legacy", "rejected": True,
        "error_code": "invalid_execution_context",
    })
    assert result.error_detail_code is None


@pytest.mark.asyncio
async def test_native_options_error_detail(monkeypatch):
    from remote_mcp_commander.agent import executor

    monkeypatch.setattr(executor, "validate_native_options", lambda *a, **kw: "fixture denied")

    def forbidden(*args, **kwargs):
        pytest.fail("denied native options must not resolve or launch")

    monkeypatch.setattr(executor, "resolve_generic_executable", forbidden)
    result = await execute_argv(
        "req-native-options", ["echo", "ok"], allowlist={"echo"},
        timeout_s=1, max_output_bytes=1024,
    )
    assert result.rejected
    assert result.error_code == "invalid_execution_context"
    assert result.error_detail_code == "native_options_invalid"
