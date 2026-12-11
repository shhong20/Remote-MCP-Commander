"""Actual signed wheel inputs and offline fixture closure on Windows.

All signing keys are ephemeral test keys. No deployment or installation.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import io
import json
import os
import sys
import tarfile
import zipfile
from ctypes import wintypes
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from remote_mcp_commander import package, package_signing, runtime_lock, runtime_signing
from remote_mcp_commander.agent import windows_credentials
from remote_mcp_commander.agent.windows_credential_acl import current_user_sid
from remote_mcp_commander.agent.windows_file_handles import _kernel32
from remote_mcp_commander.native_agent_launch import check_config
from remote_mcp_commander.native_candidate import install_runtime_candidate
from remote_mcp_commander.native_candidate_audit import _inventory, audit_candidate
from remote_mcp_commander.native_stage import stage_runtime
from remote_mcp_commander.windows_runtime_inputs import verify_windows_signed_inputs

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native Windows signed-input fixture")


def _private_root(path: Path):
    kernel = _kernel32()
    kernel.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]
    kernel.CreateDirectoryW.restype = wintypes.BOOL
    with windows_credentials._private_security(current_user_sid()) as attributes:
        if not kernel.CreateDirectoryW(str(path), ctypes.byref(attributes)):
            raise ctypes.WinError(ctypes.get_last_error())


def _write_private(path: Path, data: bytes):
    import msvcrt

    kernel = _kernel32()
    with windows_credentials._private_security(current_user_sid()) as attributes:
        handle = kernel.CreateFileW(
            str(path), 0x40000000, 0, ctypes.byref(attributes), 1, 0x00200000, None,
        )
    if handle is None or handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
    except OSError:
        kernel.CloseHandle(handle)
        raise
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _wheel(name: str, version: str, dependency: str | None = None):
    normalized = name.replace("-", "_")
    dist = f"{normalized}-{version}.dist-info"
    metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
    if dependency:
        metadata += f"Requires-Dist: {dependency}\n"
    contents = {
        f"{normalized}/__init__.py": b"# inert CI fixture\n",
        f"{dist}/METADATA": (metadata + "\n").encode(),
        f"{dist}/WHEEL": (
            b"Wheel-Version: 1.0\nGenerator: commander-fixture\n"
            b"Root-Is-Purelib: true\nTag: py3-none-any\n"
        ),
    }
    rows = []
    for filename, content in sorted(contents.items()):
        digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()
        rows.append(f"{filename},sha256={digest},{len(content)}")
    rows.append(f"{dist}/RECORD,,")
    contents[f"{dist}/RECORD"] = ("\n".join(rows) + "\n").encode()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for filename, content in sorted(contents.items()):
            archive.writestr(filename, content)
    return f"{normalized}-{version}-py3-none-any.whl", buffer.getvalue()


def _source(version="1.2.3"):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        data = b"# inert source fixture\n"
        info = tarfile.TarInfo(f"remote-mcp-commander-{version}/README.md")
        info.size = len(data)
        info.mode = 0o644
        info.mtime = 1700000000
        archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _json(model):
    return (json.dumps(model.model_dump(mode="json"), sort_keys=True) + "\n").encode()


def _sign(key, domain, data):
    return base64.b64encode(key.sign(domain + data)).decode()


def _public_key(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    )


@pytest.fixture
def signed_inputs(tmp_path):
    root = tmp_path.resolve() / "protected"
    _private_root(root)
    return _build_signed_inputs(root)


def _build_signed_inputs(root, version="1.2.3"):
    p, r, pk, rk = (root / name for name in ("package", "runtime", "package-keys", "runtime-keys"))
    for directory in (p, r, pk, rk):
        windows_credentials.create_private_directory(directory)
    wheelhouse = r / runtime_lock.WHEELHOUSE_DIRNAME
    windows_credentials.create_private_directory(wheelhouse)

    name, data = _wheel("remote-mcp-commander", version, "fixture-dependency == 1.0.0")
    dep_name, dep_data = _wheel("fixture-dependency", "1.0.0")
    source_name = f"remote-mcp-commander-{version}.tar"
    source = _source(version)
    _write_private(p / name, data)
    _write_private(p / source_name, source)
    _write_private(wheelhouse / name, data)
    _write_private(wheelhouse / dep_name, dep_data)

    def artifact(kind, filename, payload):
        return package.ArtifactRecord(
            kind=kind, filename=filename,
            sha256=hashlib.sha256(payload).hexdigest(), size=len(payload),
        )

    manifest = package.PackageManifest(
        commit_sha="1" * 40, git_tree_sha="2" * 40, source_date_epoch=1700000000,
        package_version=version, protocol_min=1, protocol_max=1,
        toolchain=package.BUILD_TOOLCHAIN,
        artifacts=[artifact("source", source_name, source), artifact("wheel", name, data)],
    )
    manifest_bytes = _json(manifest)
    package_key = Ed25519PrivateKey.generate()
    package_sig = package_signing.PackageSignature(
        key_id="fixture-package", manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        signature=_sign(package_key, package_signing.SIGNATURE_DOMAIN, manifest_bytes),
    )
    _write_private(p / package.PACKAGE_MANIFEST, manifest_bytes)
    _write_private(p / package.PACKAGE_SIGNATURE, _json(package_sig))
    _write_private(pk / "fixture-package.pem", _public_key(package_key))

    target = runtime_lock.inspect_runtime_target(sys.executable)
    assert target.system == "windows"
    lock = runtime_lock.RuntimeLock(
        package_manifest_sha256=package_sig.manifest_sha256,
        package_signing_key_id=package_sig.key_id, package_commit_sha=manifest.commit_sha,
        package_git_tree_sha=manifest.git_tree_sha, package_version=manifest.package_version,
        target=target, resolver={"pip": target.pip_version, "only_binary": True},
        wheels=runtime_lock._wheelhouse_records(wheelhouse),
    )
    lock_bytes = _json(lock)
    runtime_key = Ed25519PrivateKey.generate()
    runtime_sig = runtime_signing.RuntimeSignature(
        key_id="fixture-runtime", lock_sha256=hashlib.sha256(lock_bytes).hexdigest(),
        signature=_sign(runtime_key, runtime_signing.SIGNATURE_DOMAIN, lock_bytes),
    )
    _write_private(r / runtime_lock.RUNTIME_LOCK_FILENAME, lock_bytes)
    _write_private(r / runtime_lock.RUNTIME_SIGNATURE_FILENAME, _json(runtime_sig))
    _write_private(rk / "fixture-runtime.pem", _public_key(runtime_key))
    return dict(
        runtime_bundle=r, package_bundle=p, trusted_package_keys=pk, trusted_runtime_keys=rk,
    )


def test_real_signed_inputs_and_fixture_offline_closure(signed_inputs, monkeypatch):
    result = verify_windows_signed_inputs(**signed_inputs)
    assert result["ok"] and result["wheel_count"] == 2
    assert not result["install_ready"] and not result["dependency_closure_verified"]
    # These inherited settings must not reach pip or influence wheel selection.
    monkeypatch.setenv("PIP_FIND_LINKS", "https://example.invalid/forbidden")
    monkeypatch.setenv("PIP_INDEX_URL", "https://example.invalid/forbidden")
    monkeypatch.setenv("PYTHONPATH", "untrusted")
    result = verify_windows_signed_inputs(**signed_inputs, verify_dependencies=True)
    assert result["ok"] and result["dependency_closure_verified"]
    assert result["scope"] == "signed_inputs_and_closure"
    assert not result["install_ready"]


@pytest.mark.parametrize("tamper", ["wheel", "lock", "public-key", "package-signature"])
def test_real_signed_inputs_reject_tamper(signed_inputs, tamper):
    r = signed_inputs["runtime_bundle"]
    if tamper == "wheel":
        path = r / runtime_lock.WHEELHOUSE_DIRNAME / "fixture_dependency-1.0.0-py3-none-any.whl"
        with path.open("ab") as stream:
            stream.write(b"tamper")
    elif tamper == "lock":
        path = r / runtime_lock.RUNTIME_LOCK_FILENAME
        path.write_bytes(path.read_bytes() + b" ")
    elif tamper == "public-key":
        path = signed_inputs["trusted_runtime_keys"] / "fixture-runtime.pem"
        path.write_bytes(_public_key(Ed25519PrivateKey.generate()))
    else:
        path = signed_inputs["package_bundle"] / package.PACKAGE_SIGNATURE
        signature = json.loads(path.read_text(encoding="utf-8"))
        signature["signature"] = base64.b64encode(bytes(64)).decode()
        path.write_text(json.dumps(signature), encoding="utf-8")
    with pytest.raises(runtime_lock.RuntimeLockError, match="verification failed"):
        verify_windows_signed_inputs(**signed_inputs)


def test_native_signed_stage_is_create_only(signed_inputs):
    destination = signed_inputs["runtime_bundle"].parent / "stage"
    result = stage_runtime(destination=destination, **signed_inputs)
    assert result["ok"] and result["status"] == "staged_verified"
    assert not result["install_ready"] and not result["activated"]
    assert result["wheel_count"] == 2
    assert verify_windows_signed_inputs(
        **dict(signed_inputs, runtime_bundle=destination), verify_dependencies=True,
    )["ok"]
    with pytest.raises(OSError):
        stage_runtime(destination=destination, **signed_inputs)
    assert verify_windows_signed_inputs(**dict(signed_inputs, runtime_bundle=destination))["ok"]


def test_native_candidate_install_is_create_only(signed_inputs):
    destination = signed_inputs["runtime_bundle"].parent / "candidate"
    result = install_runtime_candidate(destination=destination, **signed_inputs)
    assert result["ok"] and result["status"] == "installed_candidate"
    assert not result["activated"] and not result["activation_ready"]
    assert result["wheel_count"] == 2
    site = destination / "venv" / "Lib" / "site-packages"
    assert (site / "fixture_dependency-1.0.0.dist-info" / "METADATA").is_file()
    assert (site / "remote_mcp_commander-1.2.3.dist-info" / "METADATA").is_file()
    with pytest.raises(OSError):
        install_runtime_candidate(destination=destination, **signed_inputs)
    assert (site / "fixture_dependency-1.0.0.dist-info" / "METADATA").is_file()


def test_native_windows_inventory_detects_file_change(signed_inputs):
    root = signed_inputs["runtime_bundle"].parent / "inventory"
    windows_credentials.create_private_directory(root)
    file = root / "fixture"
    _write_private(file, b"fixture")
    first = _inventory(root)
    assert first["fixture"]["sha256"] == hashlib.sha256(b"fixture").hexdigest()
    file.write_bytes(b"changed")
    assert _inventory(root) != first
    os.link(file, root / "hardlink")
    with pytest.raises(PermissionError):
        _inventory(root)


def test_native_windows_candidate_full_audit(signed_inputs):
    root = signed_inputs["runtime_bundle"].parent / "candidate-audit"
    options = dict(destination=root, **signed_inputs)
    assert install_runtime_candidate(**options)["ok"]
    result = audit_candidate(**options)
    assert result["ok"] and result["signed_payload_files"] > 0
    assert not result["activation_ready"]
    assert audit_candidate(
        **options, expected_inventory_sha256=result["inventory_sha256"],
    )["baseline_matched"]
    from native_install_lifecycle_fixture import exercise_review_and_service

    exercise_review_and_service(root.parent, options, result, _write_private)
    (root / "venv" / "Lib" / "site-packages" / "fixture_dependency" / "__init__.py").write_bytes(
        b"changed",
    )
    with pytest.raises(runtime_lock.RuntimeLockError, match="signed installed payload"):
        audit_candidate(**options)


def test_native_windows_protected_launch_configuration(signed_inputs):
    directory = signed_inputs["runtime_bundle"].parent / "config"
    windows_credentials.create_private_directory(directory)
    config = directory / "agent.json"
    _write_private(config, json.dumps({
        "schema_version": 1, "agent_id": "fixture",
        "gateway_ws": "wss://example.invalid/ws/agent/fixture",
    }).encode())
    windows_credentials.create_windows_token(
        directory / "agent-token", "fixture-credential-not-real",
    )
    result = check_config(config)
    assert result["ok"] and not result["activated"]
    os.link(config, directory / "hardlink")
    assert not check_config(config)["ok"]


@pytest.mark.asyncio
async def test_native_windows_tls_gateway_handshake(signed_inputs, monkeypatch):
    from test_native_agent_tls_e2e import _exercise

    root = signed_inputs["runtime_bundle"].parent / "tls-e2e"
    windows_credentials.create_private_directory(root)
    config = root / "config"
    windows_credentials.create_private_directory(config)
    await _exercise(root, config / "agent.json", _write_private, monkeypatch)


def test_native_windows_review_create_and_verify(signed_inputs, monkeypatch):
    from remote_mcp_commander import native_install_review as review

    state = signed_inputs["runtime_bundle"].parent / "review"
    payload = b'{"activated":false}\n'
    monkeypatch.setattr(review, "_review_payload", lambda **kwargs: payload)
    result = review.prepare_installation_review(state_directory=state)
    assert result["ok"] and not result["activation_ready"]
    assert review.verify_installation_review(
        state_directory=state, expected_review_sha256=result["review_sha256"],
    )["ok"]
    with pytest.raises(OSError):
        review.prepare_installation_review(state_directory=state)
    (state / "review.json").write_bytes(b"changed")
    with pytest.raises(runtime_lock.RuntimeLockError):
        review.verify_installation_review(
            state_directory=state, expected_review_sha256=result["review_sha256"],
        )


def test_native_windows_service_definition_create_and_verify(signed_inputs, monkeypatch):
    from remote_mcp_commander import native_service_stage as service

    directory = signed_inputs["runtime_bundle"].parent / "service"
    name = "agent-task.xml"
    content = b"<Task />"
    monkeypatch.setattr(service, "_definition", lambda **kwargs: (name, content))
    result = service.prepare_service_definition(service_directory=directory)
    assert result["ok"] and not result["registered"]
    assert service.verify_service_definition(service_directory=directory)["ok"]
    with pytest.raises(OSError):
        service.prepare_service_definition(service_directory=directory)
    (directory / name).write_bytes(b"changed")
    with pytest.raises(runtime_lock.RuntimeLockError):
        service.verify_service_definition(service_directory=directory)


def test_native_windows_transition_journal(signed_inputs, monkeypatch):
    from test_native_transition_journal import exercise_journal

    exercise_journal(signed_inputs["runtime_bundle"].parent, monkeypatch)


def test_native_windows_two_version_transition_round_trip(signed_inputs):
    from native_install_lifecycle_fixture import exercise_two_version_transition

    root = signed_inputs["runtime_bundle"].parent
    second = root / "second"
    windows_credentials.create_private_directory(second)
    newer = _build_signed_inputs(second, version="1.2.4")
    exercise_two_version_transition(root, signed_inputs, newer, _write_private)


def test_native_windows_atomic_selection_reconciliation(signed_inputs, monkeypatch):
    from test_native_runtime_selection import exercise_selection

    exercise_selection(signed_inputs["runtime_bundle"].parent, monkeypatch)
