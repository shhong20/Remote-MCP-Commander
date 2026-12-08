import hashlib

import httpx
import pytest

from remote_mcp_commander import native_bootstrap as bootstrap
from remote_mcp_commander.native_gateway_health import probe_gateway_health
from remote_mcp_commander.runtime_lock import RuntimeLockError


def test_bootstrap_digests_and_home(tmp_path, monkeypatch):
    base = tmp_path / "base"
    base.mkdir()
    executable = base / "python"
    executable.write_bytes(b"trusted base fixture")
    monkeypatch.setattr(bootstrap.sys, "_base_executable", str(executable))
    candidate = tmp_path / "candidate"
    venv = candidate / "venv"
    launcher, _ = bootstrap._venv_layout(venv)
    launcher.parent.mkdir(parents=True)
    launcher.write_bytes(b"trusted launcher fixture")
    config = venv / "pyvenv.cfg"
    config.write_text(
        f"home = {base}\ninclude-system-site-packages = false\n",
        encoding="utf-8",
    )
    options = {
        "expected_base_sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
        "expected_launcher_sha256": hashlib.sha256(launcher.read_bytes()).hexdigest(),
    }
    result = bootstrap.verify_bootstrap(candidate, **options)
    assert result["base_executable_matched"] and result["candidate_launcher_matched"]
    assert not result["interpreter_provenance"]
    launcher.write_bytes(b"modified")
    with pytest.raises(RuntimeLockError, match="launcher digest"):
        bootstrap.verify_bootstrap(candidate, **options)
    config.write_text(
        f"home = {candidate}\ninclude-system-site-packages = false\n",
        encoding="utf-8",
    )
    with pytest.raises(RuntimeLockError, match="home differs"):
        bootstrap.verify_bootstrap(candidate, **options)


def test_bootstrap_duplicate_configuration(tmp_path):
    config = tmp_path / "pyvenv.cfg"
    config.write_text(
        "home = /fixture\nhome = /other\ninclude-system-site-packages = false\n",
        encoding="utf-8",
    )
    with pytest.raises(RuntimeLockError, match="duplicate"):
        bootstrap._read_venv_home(config)


@pytest.mark.asyncio
async def test_real_gateway_health_route():
    from remote_mcp_commander.gateway.app import app

    result = await probe_gateway_health(
        "fixture", "wss://fixture.invalid/ws/agent/fixture",
        transport=httpx.ASGITransport(app=app),
    )
    assert result == {"ok": True, "gateway_health": True, "agent_authenticated": False}


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["ok", "redirect", "bad", "large"])
async def test_probe_no_credentials_and_no_redirect(mode):
    calls = []

    def handler(request):
        calls.append(str(request.url))
        assert request.method == "GET"
        assert "authorization" not in request.headers
        assert "cookie" not in request.headers
        if mode == "redirect":
            return httpx.Response(302, headers={"Location": "https://other.invalid/"})
        if mode == "bad":
            return httpx.Response(200, json={"status": "wrong"})
        if mode == "large":
            return httpx.Response(200, content=b"x" * 4097)
        return httpx.Response(200, json={"status": "ok"})

    result = await probe_gateway_health(
        "fixture", "wss://fixture.invalid/ws/agent/fixture",
        transport=httpx.MockTransport(handler),
    )
    assert calls == ["https://fixture.invalid/healthz"]
    assert result["ok"] == (mode == "ok")
    assert not result["agent_authenticated"]
