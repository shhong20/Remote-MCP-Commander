from pathlib import Path

import pytest

from remote_mcp_commander import native_activation as activation


@pytest.mark.parametrize("url", [
    "ws://example.invalid/ws/agent/test",
    "wss://user:secret@example.invalid/ws/agent/test",
    "wss://example.invalid/ws/agent/other",
    "wss://example.invalid/ws/agent/test?secret=x",
    "wss://example.invalid/ws/agent/test#x",
    "wss://example.invalid:99999/ws/agent/test",
    "wss:///ws/agent/test",
])
def test_reject_insecure_or_mismatched_identity(url):
    with pytest.raises(ValueError):
        activation._validate_identity("test", url)


def test_preflight_never_authorizes_activation(tmp_path, monkeypatch):
    paths = {name: tmp_path / name for name in (
        "destination", "runtime_bundle", "package_bundle",
        "trusted_package_keys", "trusted_runtime_keys",
    )}
    for path in paths.values():
        path.mkdir()
    credential = tmp_path / "credential"
    calls = []
    digest = "a" * 64
    secret = "test-credential-not-real-12345678"

    def read(path):
        calls.append(path)
        return secret

    def audit(**kwargs):
        assert kwargs["expected_inventory_sha256"] == digest
        calls.append("audit")
        return {
            "ok": True, "baseline_matched": True,
            "inventory_sha256": digest, "lock_sha256": "b" * 64,
        }

    monkeypatch.setattr(activation, "read_token", read)
    monkeypatch.setattr(activation, "audit_candidate", audit)
    result = activation.activation_preflight(
        **paths, credential=credential, expected_inventory_sha256=digest,
        agent_id="test", gateway_ws="wss://example.invalid/ws/agent/test",
    )
    assert calls == [credential, "audit"]
    assert result["ok"] and not result["activated"] and not result["activation_ready"]
    assert not result["checks"]["interpreter_provenance"]
    assert secret not in repr(result)
    assert not credential.exists()


def test_failure_redacts_details(monkeypatch):
    def reject(**kwargs):
        raise PermissionError("private detail")

    monkeypatch.setattr(activation, "activation_preflight", reject)
    result = activation.activation_preflight_cli()
    assert not result["ok"] and not result["activation_ready"]
    assert "private detail" not in repr(result)


def test_bad_digest_rejected_before_credential_read(monkeypatch):
    def unexpected(*args):
        pytest.fail("credential must not be read")

    monkeypatch.setattr(activation, "read_token", unexpected)
    with pytest.raises(ValueError, match="digest"):
        activation.activation_preflight(
            destination=Path("candidate"), runtime_bundle=Path("r"), package_bundle=Path("p"),
            trusted_package_keys=Path("pk"), trusted_runtime_keys=Path("rk"),
            expected_inventory_sha256="wrong", credential=Path("token"),
            agent_id="test", gateway_ws="wss://example.invalid/ws/agent/test",
        )
