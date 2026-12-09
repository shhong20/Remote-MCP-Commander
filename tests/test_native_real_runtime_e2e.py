"""Hosted CI qualification of the real package and complete native wheel closure.

Network access is permitted only for the CI wheel acquisition step. Signing
keys are ephemeral fixture keys, never distributed or used for release.
"""
from __future__ import annotations

import _ssl
import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_mcp_commander import package, package_signing, runtime_lock, runtime_signing
from remote_mcp_commander.agent.credential_store import create_private_directory, create_token
from remote_mcp_commander.native_activation import activation_preflight
from remote_mcp_commander.native_bootstrap import verify_bootstrap_payloads
from remote_mcp_commander.native_candidate import _venv_layout, install_runtime_candidate
from remote_mcp_commander.native_candidate_audit import audit_candidate
from remote_mcp_commander.offline_runtime import _isolated_env

pytestmark = pytest.mark.skipif(
    os.environ.get("GITHUB_ACTIONS") != "true"
    or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
    or os.environ.get("COMMANDER_CI_REAL_RUNTIME") != "1",
    reason="explicit hosted CI real package qualification",
)


def _write(path: Path, data: bytes):
    if os.name == "nt":
        from test_windows_runtime_signed_e2e import _write_private

        _write_private(path, data)
    else:
        with path.open("xb") as stream:
            stream.write(data)
        path.chmod(0o400)


def _json(model):
    return (json.dumps(model.model_dump(mode="json"), sort_keys=True) + "\n").encode()


def _sign(key, domain, data):
    return base64.b64encode(key.sign(domain + data)).decode()


def _public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _build_signed_real_inputs(root: Path):
    """Sign actual build outputs for native intake, not a production release."""
    build = root / "build"
    manifest = package.build_bundle(
        repo=Path(__file__).resolve().parents[1], commit="HEAD",
        output=build, builder_python=sys.executable,
    )
    package_dir, runtime_dir, package_keys, runtime_keys = (
        root / name for name in ("package", "runtime", "package-keys", "runtime-keys")
    )
    for directory in (package_dir, runtime_dir, package_keys, runtime_keys):
        create_private_directory(directory)
    for file in build.iterdir():
        _write(package_dir / file.name, file.read_bytes())
    manifest_bytes = (package_dir / package.PACKAGE_MANIFEST).read_bytes()
    package_key = Ed25519PrivateKey.generate()
    package_sig = package_signing.PackageSignature(
        key_id="ci-package", manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        signature=_sign(package_key, package_signing.SIGNATURE_DOMAIN, manifest_bytes),
    )
    _write(package_dir / package.PACKAGE_SIGNATURE, _json(package_sig))
    _write(package_keys / "ci-package.pem", _public(package_key))
    package_signing.verify_signed_package_bundle(package_dir, trusted_keys_dir=package_keys)

    acquisition = root / "acquisition"
    create_private_directory(acquisition)
    wheel = next(item for item in manifest.artifacts if item.kind == "wheel")
    env = _isolated_env(acquisition)
    env.pop("PIP_NO_INDEX")
    # CI acquisition only: use the public index, no inherited private index,
    # proxy, credentials or arbitrary dependency source configuration.
    subprocess.run([
        sys.executable, "-I", "-m", "pip", "download",
        "--index-url", "https://pypi.org/simple", "--only-binary=:all:",
        "--disable-pip-version-check", "--no-cache-dir", "--no-input",
        "--timeout", "20", "--dest", str(acquisition), str(package_dir / wheel.filename),
    ], cwd=acquisition, env=env, timeout=300, check=True)
    wheelhouse = runtime_dir / runtime_lock.WHEELHOUSE_DIRNAME
    create_private_directory(wheelhouse)
    downloads = sorted(acquisition.glob("*.whl"))
    assert len(downloads) > 1, "real dependency closure required"
    for file in downloads:
        assert 0 < file.stat().st_size <= package.MAX_ARTIFACT_BYTES
        _write(wheelhouse / file.name, file.read_bytes())

    target = runtime_lock.inspect_runtime_target(sys.executable)
    lock = runtime_lock.RuntimeLock(
        package_manifest_sha256=package_sig.manifest_sha256,
        package_signing_key_id=package_sig.key_id, package_commit_sha=manifest.commit_sha,
        package_git_tree_sha=manifest.git_tree_sha, package_version=manifest.package_version,
        target=target, resolver={"pip": target.pip_version, "only_binary": True},
        wheels=runtime_lock._wheelhouse_records(wheelhouse),
    )
    # Cross-check all signed wheel hashes with an independent binary read
    # before signing. A platform-specific descriptor mode must not alter bytes.
    for record in lock.wheels:
        raw = (wheelhouse / record.filename).read_bytes()
        assert (hashlib.sha256(raw).hexdigest(), len(raw)) == (record.sha256, record.size)
    lock_bytes = _json(lock)
    runtime_key = Ed25519PrivateKey.generate()
    signature = runtime_signing.RuntimeSignature(
        key_id="ci-runtime", lock_sha256=hashlib.sha256(lock_bytes).hexdigest(),
        signature=_sign(runtime_key, runtime_signing.SIGNATURE_DOMAIN, lock_bytes),
    )
    _write(runtime_dir / runtime_lock.RUNTIME_LOCK_FILENAME, lock_bytes)
    _write(runtime_dir / runtime_lock.RUNTIME_SIGNATURE_FILENAME, _json(signature))
    _write(runtime_keys / "ci-runtime.pem", _public(runtime_key))
    return manifest, lock, dict(
        destination=root / "candidate", package_bundle=package_dir,
        runtime_bundle=runtime_dir, trusted_package_keys=package_keys,
        trusted_runtime_keys=runtime_keys,
    )


# Fixed test orchestration script executed by the installed interpreter.
# Both endpoints use the installed modules, in separate Python processes.
# Only the fixture CA is injected; TLS verification remains enabled.
_INSTALLED_TLS_PROBE = r"""
import asyncio
import json
import os
import socket
import sys
from pathlib import Path

import httpx
import uvicorn

from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.native_agent_launch import IsolatedAgentSettings

root, config, cert, private = map(Path, sys.argv[1:5])
control = sys.stdin.read().strip()
settings = IsolatedAgentSettings(
    agent_tokens_json=json.dumps({"native-ci-real": "fixture-only-credential"}),
    control_token=control, registry_path=str(root / "fixture-registry.json"),
    audit_path=str(root / "fixture-audit.jsonl"), request_timeout_s=5,
)
settings.validate_gateway_security()
original = gateway.get_settings
gateway.get_settings = lambda: settings
gateway.app.dependency_overrides[original] = lambda: settings
agent_id = "native-ci-real"
port = int(sys.argv[5])
# Fixed read-only fixture, no caller-supplied code, command dispatch, or shell.
agent_probe = '''
import asyncio
import json
import os
import sys
from pathlib import Path

from remote_mcp_commander import native_agent_handshake as diagnostic
from remote_mcp_commander.native_agent_foreground import run_foreground_check

diagnostic.certifi.where = lambda: sys.argv[2]
result = asyncio.run(run_foreground_check(Path(sys.argv[1])))
print(json.dumps({"pid": os.getpid(), "ppid": os.getppid(), "result": result}), flush=True)
raise SystemExit(0 if result["ok"] else 1)
'''


async def until(predicate):
    async with asyncio.timeout(10):
        while not predicate():
            await asyncio.sleep(0.02)


async def exercise():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", port))
        listener.listen(128)
        server = uvicorn.Server(uvicorn.Config(
            gateway.app, host="127.0.0.1", port=port, log_level="warning",
            access_log=False, timeout_graceful_shutdown=5,
            ssl_certfile=str(cert), ssl_keyfile=str(private),
        ))
        task = asyncio.create_task(server.serve(sockets=[listener]))
        agent = None
        try:
            await until(lambda: server.started)
            agent = await asyncio.create_subprocess_exec(
                sys.executable, "-I", "-B", "-c", agent_probe, str(config), str(cert),
                cwd=root, stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            await until(lambda: agent_id in gateway.connections or agent.returncode is not None)
            assert agent.returncode is None, "Agent exited before Hello"
            connection = gateway.connections[agent_id]
            assert connection.protocol_version is not None
            assert set(connection.capabilities) == {
                "device.ping", "diagnostics.system_health",
            }
            async with httpx.AsyncClient(
                base_url=f"https://127.0.0.1:{port}", verify=str(cert),
                trust_env=False, timeout=8,
            ) as http:
                denied = await http.post(f"/api/v1/agents/{agent_id}/ping")
                assert denied.status_code in (401, 403)
                http.headers["Authorization"] = f"Bearer {control}"
                ping = await http.post(f"/api/v1/agents/{agent_id}/ping")
                assert ping.status_code == 200 and ping.json()["agent_id"] == agent_id
                health = await http.post(f"/api/v1/agents/{agent_id}/diagnostics/health")
                assert health.status_code == 200 and health.json()["request_id"]
            stdout, _ = await asyncio.wait_for(agent.communicate(), 10)
            assert agent.returncode == 0, "installed Agent process failed"
            result = json.loads(stdout)
            # Windows CPython venv launchers may redirect to a child of
            # the subprocess PID. Require the exact launcher or its direct
            # child, never merely an arbitrary different process.
            assert result["pid"] != os.getpid(), "Agent shares Gateway process"
            if os.name == "nt":
                assert (
                    result["pid"] == agent.pid or result["ppid"] == agent.pid
                ), "Agent PID is not the launched Windows process or its child"
            else:
                assert result["pid"] == agent.pid, "Agent PID differs from subprocess"
            assert result["result"] == {
                "ok": True, "foreground_verified": True, "activated": False,
            }
            await until(lambda: agent_id not in gateway.connections)
        finally:
            try:
                if agent is not None and agent.returncode is None:
                    agent.kill()
                    await asyncio.wait_for(agent.communicate(), 5)
            finally:
                server.should_exit = True
                await asyncio.wait_for(task, 15)


asyncio.run(exercise())
print("REAL_INSTALLED_TLS_GATEWAY_PING_HEALTH_PASS")
print("REAL_INSTALLED_SEPARATE_AGENT_PROCESS_PASS")
"""


def _exercise_installed_tls(root, config, launcher, port):
    from test_native_agent_tls_e2e import _tls_fixture

    cert, private = _tls_fixture(root)
    result = subprocess.run([
        str(launcher), "-I", "-B", "-c", _INSTALLED_TLS_PROBE,
        str(root), str(config), str(cert), str(private), str(port),
    ], cwd=root, env=_isolated_env(root), input=secrets.token_hex(32),
        capture_output=True, text=True, encoding="utf-8", timeout=90)
    assert result.returncode == 0, "installed TLS probe failed: " + result.stderr[-3000:]
    assert result.stdout.strip().splitlines() == [
        "REAL_INSTALLED_TLS_GATEWAY_PING_HEALTH_PASS",
        "REAL_INSTALLED_SEPARATE_AGENT_PROCESS_PASS",
    ]
    print(result.stdout.strip(), flush=True)


def _fixture_bootstrap_manifest():
    """Capture actual hosted runner files, never production trust evidence."""
    prefix = Path(sys.base_prefix).resolve(strict=True)
    base = Path(sys._base_executable).resolve(strict=True)
    stdlib = Path(sysconfig.get_path("stdlib")).resolve(strict=True)
    paths = [
        base, stdlib / "encodings" / "__init__.py", stdlib / "ssl.py",
        Path(_ssl.__file__).resolve(strict=True),
    ]
    entries = {
        path.resolve(strict=True).relative_to(prefix).as_posix():
            hashlib.sha256(path.read_bytes()).hexdigest()
        for path in paths
    }
    assert len(entries) == 4
    digest = hashlib.sha256(json.dumps(
        {"schema_version": 1, "files": entries},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")).hexdigest()
    verified = verify_bootstrap_payloads(
        manifest=entries, expected_manifest_sha256=digest,
    )
    assert verified["payload_manifest_matched"] and verified["payload_files_checked"] == 4
    assert not verified["interpreter_provenance"]
    return entries, digest, hashlib.sha256(base.read_bytes()).hexdigest()


def _exercise(root: Path):
    entries, payload_digest, base_digest = _fixture_bootstrap_manifest()
    print("REAL_BOOTSTRAP_FIXTURE_BASELINE_PASS files=4", flush=True)
    manifest, lock, options = _build_signed_real_inputs(root)
    installed = install_runtime_candidate(**options)
    assert installed["wheel_count"] == len(lock.wheels)
    assert installed["ok"] and not installed["activated"]
    print(f"REAL_RUNTIME_INSTALL_PASS wheels={len(lock.wheels)}", flush=True)
    baseline = audit_candidate(**options)
    assert baseline["ok"] and baseline["package_version"] == manifest.package_version
    print(f"REAL_RUNTIME_AUDIT_PASS files={baseline['signed_payload_files']}", flush=True)

    config = root / "config"
    create_private_directory(config)
    # Reserve a loopback port for the installed test process. The child
    # binds it itself; if another process claims it, fail without retry.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    _write(config / "agent.json", json.dumps({
        "schema_version": 1, "agent_id": "native-ci-real",
        "gateway_ws": f"wss://127.0.0.1:{port}/ws/agent/native-ci-real",
    }).encode())
    if os.name == "posix":
        (config / "agent.json").chmod(0o600)
    create_token(config / "agent-token", "fixture-only-credential")
    launcher, site = _venv_layout(options["destination"] / "venv")
    # Test-only import probe of the actual installed modules; no Agent loop.
    probe = subprocess.run([
        str(launcher), "-I", "-B", "-c",
        "import importlib.metadata, json, sys, remote_mcp_commander;"
        "import remote_mcp_commander.agent.main, remote_mcp_commander.gateway.app;"
        "print(json.dumps({'version': importlib.metadata.version('remote-mcp-commander'),"
        "'module': remote_mcp_commander.__file__, 'prefix': sys.prefix}))",
    ], cwd=root, env=_isolated_env(root), capture_output=True, text=True,
        encoding="utf-8", timeout=45, check=True)
    actual = json.loads(probe.stdout)
    assert actual["version"] == manifest.package_version
    assert Path(actual["module"]).resolve() == (
        site / "remote_mcp_commander" / "__init__.py"
    ).resolve()
    assert Path(actual["prefix"]).resolve() == (options["destination"] / "venv").resolve()
    checked = subprocess.run([
        str(launcher), "-I", "-B", "-m", "remote_mcp_commander.native_agent_launch",
        "--check-config", str(config / "agent.json"),
    ], cwd=root, env=_isolated_env(root), capture_output=True, text=True,
        encoding="utf-8", timeout=45, check=True)
    result = json.loads(checked.stdout)
    assert result["ok"] and not result["activated"]
    assert audit_candidate(
        **options, expected_inventory_sha256=baseline["inventory_sha256"],
    )["baseline_matched"]
    print("REAL_RUNTIME_IMPORT_CONFIG_POST_AUDIT_PASS", flush=True)
    preflight_options = dict(
        **options, expected_inventory_sha256=baseline["inventory_sha256"],
        credential=config / "agent-token", agent_id="native-ci-real",
        gateway_ws=f"wss://127.0.0.1:{port}/ws/agent/native-ci-real",
        expected_base_sha256=base_digest,
        expected_launcher_sha256=hashlib.sha256(launcher.read_bytes()).hexdigest(),
        bootstrap_payload_manifest=entries,
        expected_payload_manifest_sha256=payload_digest,
    )
    reviewed = activation_preflight(**preflight_options)
    checks = reviewed["checks"]
    assert reviewed["ok"] and not reviewed["activation_ready"] and not reviewed["activated"]
    assert checks["payload_manifest_matched"] and checks["payload_files_checked"] == 4
    assert checks["base_executable_matched"] and checks["candidate_launcher_matched"]
    assert not checks["full_distribution_verified"] and not checks["interpreter_provenance"]
    print("REAL_BOOTSTRAP_FIXTURE_PREFLIGHT_PASS", flush=True)
    _exercise_installed_tls(root, config / "agent.json", launcher, port)
    assert audit_candidate(
        **options, expected_inventory_sha256=baseline["inventory_sha256"],
    )["baseline_matched"]
    print("REAL_INSTALLED_TLS_POST_AUDIT_PASS", flush=True)
    rechecked = activation_preflight(**preflight_options)
    assert rechecked == reviewed, "bootstrap or candidate evidence changed after TLS"
    print("REAL_BOOTSTRAP_FIXTURE_POST_TLS_PASS", flush=True)


def test_real_package_native_install_and_import():
    if os.name == "posix":
        assert os.getuid() != 0, "ordinary CI user required"
    with tempfile.TemporaryDirectory(dir=Path.home(), prefix="rmc-real-") as raw:
        root = Path(raw).resolve()
        if os.name == "nt":
            from test_windows_runtime_signed_e2e import _private_root

            protected = root / "p"
            _private_root(protected)
            root = protected
        _exercise(root)
