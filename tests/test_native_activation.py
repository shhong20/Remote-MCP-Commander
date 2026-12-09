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


def test_preflight_binds_manifest_without_authorizing_activation(tmp_path, monkeypatch):
    paths = {name: tmp_path / name for name in (
        "destination", "runtime_bundle", "package_bundle",
        "trusted_package_keys", "trusted_runtime_keys",
    )}
    for path in paths.values():
        path.mkdir()
    monkeypatch.setattr(activation, "read_token", lambda path: "fixture-credential-only")
    monkeypatch.setattr(activation, "audit_candidate", lambda **kwargs: {
        "ok": True, "baseline_matched": True,
        "inventory_sha256": "a" * 64, "lock_sha256": "b" * 64,
    })
    monkeypatch.setattr(activation, "verify_bootstrap", lambda *args, **kwargs: {
        "base_executable_matched": True, "candidate_launcher_matched": True,
        "bootstrap_home_matched": True, "interpreter_provenance": False,
    })
    options = dict(
        **paths, credential=tmp_path / "credential", expected_inventory_sha256="a" * 64,
        agent_id="test", gateway_ws="wss://example.invalid/ws/agent/test",
        expected_base_sha256="c" * 64, expected_launcher_sha256="d" * 64,
    )
    baseline = activation.activation_preflight(**options)
    assert not baseline["checks"]["payload_manifest_matched"]
    entries = {"Lib/fixture.py": "e" * 64}
    calls = []

    def verify(**kwargs):
        calls.append(kwargs)
        return {
            "payload_manifest_matched": True, "payload_files_checked": 1,
            "payload_manifest_sha256": kwargs["expected_manifest_sha256"],
            "interpreter_provenance": False, "full_distribution_verified": False,
        }

    monkeypatch.setattr(activation, "verify_bootstrap_payloads", verify)
    reviewed = activation.activation_preflight(
        **options, bootstrap_payload_manifest=entries,
        expected_payload_manifest_sha256="f" * 64,
    )
    assert calls == [{"manifest": entries, "expected_manifest_sha256": "f" * 64}]
    assert reviewed["binding_sha256"] != baseline["binding_sha256"]
    assert reviewed["checks"]["payload_manifest_matched"]
    assert not reviewed["checks"]["full_distribution_verified"]
    assert not reviewed["checks"]["interpreter_provenance"]
    assert not reviewed["activation_ready"] and not reviewed["activated"]

    assert not reviewed["checks"]["prefix_file_coverage_matched"]

    def verify_exact(**kwargs):
        return {
            **verify(**kwargs),
            "prefix_file_coverage_matched": True,
            "prefix_files_checked": 1,
        }

    monkeypatch.setattr(activation, "verify_bootstrap_prefix", verify_exact)
    exact_options = dict(
        **options, bootstrap_payload_manifest=entries,
        expected_payload_manifest_sha256="f" * 64,
        require_exact_bootstrap_prefix=True,
    )
    exact = activation.activation_preflight(**exact_options)
    assert exact["binding_sha256"] != reviewed["binding_sha256"]
    assert exact["checks"]["prefix_file_coverage_matched"]
    assert not exact["activation_ready"] and not exact["checks"]["interpreter_provenance"]

    monkeypatch.setattr(activation, "verify_bootstrap_prefix", verify)
    assert not activation.activation_preflight_cli(**exact_options)["ok"]

    def reject(**kwargs):
        raise activation.RuntimeLockError("payload mismatch")

    monkeypatch.setattr(activation, "verify_bootstrap_payloads", reject)
    assert not activation.activation_preflight_cli(
        **options, bootstrap_payload_manifest=entries,
        expected_payload_manifest_sha256="f" * 64,
    )["ok"]


@pytest.mark.parametrize("extra", [
    {"bootstrap_payload_manifest": {"fixture": "e" * 64}},
    {"expected_payload_manifest_sha256": "f" * 64},
    {"require_exact_bootstrap_prefix": True},
    {"bootstrap_payload_manifest": {"fixture": "e" * 64},
     "expected_payload_manifest_sha256": "f" * 64},
])
def test_incomplete_payload_inputs_rejected_before_token_read(monkeypatch, extra):
    def unexpected(*args):
        pytest.fail("credential must not be read")

    monkeypatch.setattr(activation, "read_token", unexpected)
    with pytest.raises(ValueError, match="required"):
        activation.activation_preflight(
            destination=Path("candidate"), runtime_bundle=Path("r"), package_bundle=Path("p"),
            trusted_package_keys=Path("pk"), trusted_runtime_keys=Path("rk"),
            expected_inventory_sha256="a" * 64, credential=Path("token"),
            agent_id="test", gateway_ws="wss://example.invalid/ws/agent/test", **extra,
        )
