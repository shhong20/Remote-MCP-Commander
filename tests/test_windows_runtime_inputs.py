import json
import os
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from remote_mcp_commander import runtime_lock
from remote_mcp_commander import windows_runtime_inputs as inputs


def test_standard_windows_runtime_stays_disabled(monkeypatch):
    target = runtime_lock.RuntimeTarget(
        system="windows", machine="x86_64", platform_tag="win-amd64",
    )
    monkeypatch.setattr(runtime_lock, "inspect_runtime_target", lambda _: target)
    with pytest.raises(runtime_lock.RuntimeLockError, match="trust-path"):
        runtime_lock._runtime_target("python")


def test_windows_input_verifier_is_native_only():
    if os.name == "nt":
        pytest.skip("non-Windows rejection")
    with pytest.raises(runtime_lock.RuntimeLockError, match="native Windows"):
        inputs.verify_windows_signed_inputs(
            runtime_bundle=Path("runtime"), package_bundle=Path("package"),
            trusted_package_keys=Path("package-keys"), trusted_runtime_keys=Path("runtime-keys"),
        )


def test_verification_lifecycle_keeps_lock_and_never_enables_install(monkeypatch, capsys):
    calls = []
    target = runtime_lock.RuntimeTarget(
        system="windows", machine="x86_64", platform_tag="win-amd64",
    )
    monkeypatch.setattr(inputs, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(inputs, "sys", SimpleNamespace(platform="win32", executable="fixture"))
    monkeypatch.setattr(inputs, "inspect_runtime_target", lambda _: target)

    @contextmanager
    def pinned(*paths):
        calls.append("pin")
        yield SimpleNamespace(directories=4, files=5)
        calls.append("recheck")

    def signature(*args):
        assert calls == ["pin"]
        calls.append("signature")
        return Path("runtime"), "signature", "digest"

    def verify(**kwargs):
        assert calls == ["pin", "signature"] and kwargs["current_target"] == target
        calls.append("hashes")
        return SimpleNamespace(target=target, package_version="1.2.3", wheels=[1]), None

    def unchanged(*args):
        assert calls == ["pin", "signature", "hashes"]
        calls.append("signature-recheck")

    monkeypatch.setattr(inputs, "verified_trust_inputs", pinned)
    monkeypatch.setattr(inputs, "_verify_lock_signature", signature)
    monkeypatch.setattr(inputs, "_verify_runtime_inputs", verify)
    monkeypatch.setattr(inputs, "_assert_lock_signature_unchanged", unchanged)
    assert runtime_lock.main([
        "verify-windows-inputs", "--runtime-bundle", "runtime", "--package-bundle", "package",
        "--trusted-package-keys", "package-keys", "--trusted-runtime-keys", "runtime-keys",
        "--json",
    ]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] and not result["install_ready"]
    assert result["dependency_closure_verified"] is False
    assert calls == ["pin", "signature", "hashes", "signature-recheck", "recheck"]


def test_final_handle_recheck_failure_cannot_return_success(monkeypatch):
    target = runtime_lock.RuntimeTarget(
        system="windows", machine="x86_64", platform_tag="win-amd64",
    )
    monkeypatch.setattr(inputs, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(inputs, "sys", SimpleNamespace(platform="win32", executable="fixture"))
    monkeypatch.setattr(inputs, "inspect_runtime_target", lambda _: target)

    @contextmanager
    def pinned(*paths):
        yield SimpleNamespace(directories=4, files=5)
        raise PermissionError("private native detail")

    monkeypatch.setattr(inputs, "verified_trust_inputs", pinned)
    monkeypatch.setattr(inputs, "_verify_lock_signature", lambda *a: (Path("r"), "s", "d"))
    monkeypatch.setattr(inputs, "_verify_runtime_inputs", lambda **kw: (
        SimpleNamespace(target=target, package_version="1.2.3", wheels=[1]), None,
    ))
    monkeypatch.setattr(inputs, "_assert_lock_signature_unchanged", lambda *a: None)
    with pytest.raises(runtime_lock.RuntimeLockError, match="verification failed") as exc:
        inputs.verify_windows_signed_inputs(
            runtime_bundle=Path("r"), package_bundle=Path("p"),
            trusted_package_keys=Path("pk"), trusted_runtime_keys=Path("rk"),
        )
    assert "private native detail" not in str(exc.value)
