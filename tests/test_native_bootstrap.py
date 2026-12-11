import hashlib
import json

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


def _payload_manifest_digest(entries):
    return hashlib.sha256(json.dumps(
        {"schema_version": 1, "files": entries},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")).hexdigest()


def test_bootstrap_payload_manifest(tmp_path, monkeypatch):
    base = tmp_path.resolve() / "base"
    lib = base / "Lib"
    lib.mkdir(parents=True)
    (lib / "fixture.py").write_bytes(b"fixture")
    (lib / "__init__.py").write_bytes(b"")
    (base / "python311.dll").write_bytes(b"\x00\x1a\r\n")
    monkeypatch.setattr(bootstrap.sys, "base_prefix", str(base))
    entries = {
        name: hashlib.sha256((base / name).read_bytes()).hexdigest()
        for name in ("Lib/fixture.py", "Lib/__init__.py", "python311.dll")
    }
    digest = _payload_manifest_digest(entries)
    result = bootstrap.verify_bootstrap_payloads(
        manifest=entries, expected_manifest_sha256=digest,
    )
    assert result["payload_manifest_matched"] and result["payload_files_checked"] == 3
    assert not result["interpreter_provenance"] and not result["full_distribution_verified"]
    with pytest.raises(RuntimeLockError, match="manifest digest mismatch"):
        bootstrap.verify_bootstrap_payloads(
            manifest=entries, expected_manifest_sha256="0" * 64,
        )
    (lib / "fixture.py").write_bytes(b"changed")
    with pytest.raises(RuntimeLockError, match="payload digest mismatch"):
        bootstrap.verify_bootstrap_payloads(manifest=entries, expected_manifest_sha256=digest)


@pytest.mark.parametrize("name", [
    "../outside.py", "/absolute.py", "C:/python.dll", "Lib//fixture.py",
    "Lib/./fixture.py", "Lib/fixture.py:stream", "Lib\\fixture.py",
    "Lib/CON", "Lib/fixture.py.", "Lib/fixture.py ",
    "Lib/NUL.txt", "Lib/com1.py", "Lib/LPT9", "Lib/aux.dat",
])
def test_bootstrap_payload_rejects_invalid_paths(name):
    entries = {name: "a" * 64}
    with pytest.raises(ValueError, match="manifest entry"):
        bootstrap.verify_bootstrap_payloads(
            manifest=entries, expected_manifest_sha256=_payload_manifest_digest(entries),
        )


def test_bootstrap_payload_rejects_case_collision():
    entries = {"Lib/test.py": "a" * 64, "lib/TEST.py": "b" * 64}
    with pytest.raises(ValueError, match="ambiguous"):
        bootstrap.verify_bootstrap_payloads(
            manifest=entries, expected_manifest_sha256=_payload_manifest_digest(entries),
        )


def test_bootstrap_payload_rejects_directory_and_missing_file(tmp_path, monkeypatch):
    base = tmp_path.resolve()
    (base / "directory").mkdir()
    monkeypatch.setattr(bootstrap.sys, "base_prefix", str(base))
    for name, error in (("directory", RuntimeLockError), ("missing.py", OSError)):
        entries = {name: "a" * 64}
        with pytest.raises(error):
            bootstrap.verify_bootstrap_payloads(
                manifest=entries, expected_manifest_sha256=_payload_manifest_digest(entries),
            )


@pytest.fixture
def standalone_prefix(tmp_path, monkeypatch):
    root = tmp_path.resolve() / "python"
    (root / "Lib").mkdir(parents=True)
    executable = root / "python.exe"
    executable.write_bytes(b"interpreter fixture")
    (root / "Lib" / "fixture.py").write_bytes(b"module fixture")
    (root / "Lib" / "__init__.py").write_bytes(b"")
    monkeypatch.setattr(bootstrap.sys, "base_prefix", str(root))
    monkeypatch.setattr(bootstrap.sys, "_base_executable", str(executable))
    entries = {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in root.rglob("*") if path.is_file()
    }
    return root, entries


def test_exact_bootstrap_prefix_coverage(standalone_prefix):
    root, entries = standalone_prefix
    result = bootstrap.verify_bootstrap_prefix(
        manifest=entries, expected_manifest_sha256=_payload_manifest_digest(entries),
    )
    assert result["prefix_file_coverage_matched"]
    assert result["prefix_files_checked"] == 3
    assert not result["full_distribution_verified"] and not result["interpreter_provenance"]


@pytest.mark.parametrize("change, message", [
    ("extra", "file coverage mismatch"),
    ("omitted", "file coverage mismatch"),
    ("base", "base executable absent"),
])
def test_bootstrap_prefix_rejects_uncovered_files(standalone_prefix, change, message):
    root, entries = standalone_prefix
    if change == "extra":
        (root / "Lib" / "unexpected.py").write_bytes(b"extra")
    elif change == "omitted":
        del entries["Lib/fixture.py"]
    else:
        del entries["python.exe"]
    with pytest.raises(RuntimeLockError, match=message):
        bootstrap.verify_bootstrap_prefix(
            manifest=entries, expected_manifest_sha256=_payload_manifest_digest(entries),
        )


def test_bootstrap_prefix_rejects_linked_layout(standalone_prefix):
    root, entries = standalone_prefix
    try:
        (root / "linked.py").symlink_to(root / "Lib" / "fixture.py")
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not available")
    with pytest.raises(RuntimeLockError, match="unsupported bootstrap prefix entry"):
        bootstrap.verify_bootstrap_prefix(
            manifest=entries, expected_manifest_sha256=_payload_manifest_digest(entries),
        )


def test_bootstrap_prefix_detects_inventory_change(standalone_prefix, monkeypatch):
    root, entries = standalone_prefix
    snapshot = bootstrap._prefix_snapshot
    calls = []

    def changing(path):
        calls.append(path)
        if len(calls) == 2:
            (root / "unexpected.py").write_bytes(b"new")
        return snapshot(path)

    monkeypatch.setattr(bootstrap, "_prefix_snapshot", changing)
    with pytest.raises(RuntimeLockError, match="changed during verification"):
        bootstrap.verify_bootstrap_prefix(
            manifest=entries, expected_manifest_sha256=_payload_manifest_digest(entries),
        )

@pytest.mark.parametrize("part", ["console.py", "null.txt", "com10.py", "lpt0.py"])
def test_ordinary_windows_path_component_not_reserved(part):
    assert not bootstrap._windows_reserved_part(part)
