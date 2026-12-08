import httpx
import pytest

from remote_mcp_commander.agent import credential_store, enroll
from remote_mcp_commander.config import Settings
from remote_mcp_commander.native_install import main

_TOKEN = "test-credential-not-real-12345678"


def test_native_prepare_cli(monkeypatch, tmp_path, capsys):
    from remote_mcp_commander import native_install

    seen = []
    monkeypatch.setattr(native_install, "create_private_directory", seen.append)
    target = tmp_path / "config"
    assert main(["prepare-credentials", "--directory", str(target)]) == 0
    assert seen == [target]
    assert "private_directory_created" in capsys.readouterr().out
    assert not target.exists()


def test_native_read_has_no_inline_or_legacy_fallback(monkeypatch, tmp_path):
    path = tmp_path / "agent-token"
    path.write_text(_TOKEN, encoding="ascii")
    settings = Settings(
        _env_file=None, native_credential_storage_enabled=True,
        agent_token_file=str(path), agent_token="",
    )
    seen = []

    def read(target):
        seen.append(target)
        raise PermissionError("native storage denied")

    monkeypatch.setattr(credential_store, "read_token", read)
    with pytest.raises(PermissionError):
        settings.load_agent_token()
    assert seen == [path]
    with pytest.raises(ValueError, match="not an inline token"):
        settings.model_copy(update={"agent_token": _TOKEN}).load_agent_token()
    assert seen == [path]


def test_native_read_uses_protected_backend(monkeypatch, tmp_path):
    path = tmp_path / "agent-token"
    monkeypatch.setattr(credential_store, "read_token", lambda target: _TOKEN)
    settings = Settings(
        _env_file=None, native_credential_storage_enabled=True,
        agent_token_file=str(path), agent_token="",
    )
    assert settings.load_agent_token() == _TOKEN


@pytest.mark.asyncio
async def test_native_enrollment_preflight_before_network(monkeypatch, tmp_path):
    def deny(path):
        raise FileExistsError("credential destination already exists")

    def unexpected(**kwargs):
        pytest.fail("network called before local preflight")

    monkeypatch.setattr(enroll, "require_new_destination", deny)
    monkeypatch.setattr(enroll.httpx, "AsyncClient", unexpected)
    with pytest.raises(FileExistsError):
        await enroll.enroll_agent(
            gateway_url="https://example.invalid", agent_id="fixture",
            code="test-code", token_path=tmp_path / "agent-token", native_storage=True,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("returned_id,store_failure", [
    ("fixture", False), ("other", False), ("fixture", True),
])
async def test_native_claim_identity_and_storage(monkeypatch, tmp_path, returned_id, store_failure):
    path = tmp_path / "agent-token"
    calls = []
    original = httpx.AsyncClient

    def handler(request):
        assert calls == ["preflight"]
        assert request.url.path == "/api/v1/enrollments/claim"
        calls.append("claim")
        return httpx.Response(200, json={"agent_id": returned_id, "agent_token": _TOKEN})

    def factory(**kwargs):
        assert kwargs["trust_env"] is False and kwargs["follow_redirects"] is False
        return original(transport=httpx.MockTransport(handler), **kwargs)

    def preflight(target):
        assert target == path
        calls.append("preflight")

    def store(target, token):
        assert target == path and token == _TOKEN
        calls.append("store")
        if store_failure:
            raise OSError("private detail")

    monkeypatch.setattr(enroll.httpx, "AsyncClient", factory)
    monkeypatch.setattr(enroll, "require_new_destination", preflight)
    monkeypatch.setattr(enroll, "create_token", store)
    options = dict(
        gateway_url="https://example.invalid", agent_id="fixture",
        code="test-code", token_path=path, native_storage=True,
    )
    if returned_id != "fixture" or store_failure:
        with pytest.raises(RuntimeError, match="do not retry") as exc:
            await enroll.enroll_agent(**options)
        assert _TOKEN not in str(exc.value) and "private detail" not in str(exc.value)
    else:
        assert await enroll.enroll_agent(**options) == path
    expected = ["preflight", "claim"]
    if returned_id == "fixture":
        expected.append("store")
    assert calls == expected
