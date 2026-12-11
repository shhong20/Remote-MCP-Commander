"""Publisher policy and fail-closed orchestration tests; not real Sigstore evidence."""
import hashlib

import pytest

from remote_mcp_commander import native_python_publisher as publisher
from remote_mcp_commander.runtime_lock import RuntimeLockError


@pytest.fixture
def inputs(tmp_path):
    root = tmp_path.resolve()
    artifact = root / "Python-3.11.18.tgz"
    bundle = root / (artifact.name + ".sigstore")
    artifact.write_bytes(b"source fixture")
    bundle.write_bytes(b"bundle fixture")
    return dict(
        artifact=artifact, bundle=bundle,
        expected_artifact_sha256=hashlib.sha256(artifact.read_bytes()).hexdigest(),
    )


def test_verified_artifact_does_not_authorize_activation(inputs, monkeypatch):
    calls = []
    monkeypatch.setattr(publisher, "_verify_sigstore", lambda *args: calls.append(args))
    result = publisher.verify_cpython_source_publisher(**inputs)
    assert calls == [(b"source fixture", b"bundle fixture")]
    assert result["publisher_signature_verified"]
    assert result["artifact_sha256"] == inputs["expected_artifact_sha256"]
    assert result["signer_identity"] == "pablogsal@python.org"
    assert result["oidc_issuer"] == "https://accounts.google.com"
    assert not result["interpreter_provenance"] and not result["activation_ready"]


def test_changed_artifact_rejected_before_verification(inputs, monkeypatch):
    def unexpected(*args):
        pytest.fail("signature verifier must not receive mismatched artifact")

    monkeypatch.setattr(publisher, "_verify_sigstore", unexpected)
    inputs["artifact"].write_bytes(b"modified fixture")
    with pytest.raises(RuntimeLockError, match="digest mismatch"):
        publisher.verify_cpython_source_publisher(**inputs)


def test_signature_failure_propagates(inputs, monkeypatch):
    def reject(*args):
        raise RuntimeLockError("signature verification failed")

    monkeypatch.setattr(publisher, "_verify_sigstore", reject)
    with pytest.raises(RuntimeLockError, match="signature verification failed"):
        publisher.verify_cpython_source_publisher(**inputs)


@pytest.mark.parametrize("name", [
    "Python-3.12.0.tgz", "python-3.11.9-amd64.exe", "Python-3.11.01.tgz",
    "Python-3.11.9.zip",
])
def test_unsupported_artifact_policy(inputs, name):
    artifact = inputs["artifact"].with_name(name)
    inputs.update(artifact=artifact, bundle=artifact.with_name(name + ".sigstore"))
    with pytest.raises(ValueError, match="source artifact"):
        publisher.verify_cpython_source_publisher(**inputs)


def test_missing_or_invalid_bundle_rejected(inputs):
    inputs["bundle"].unlink()
    with pytest.raises(OSError):
        publisher.verify_cpython_source_publisher(**inputs)
    inputs["bundle"].write_bytes(b"")
    with pytest.raises(RuntimeError, match="size"):
        publisher.verify_cpython_source_publisher(**inputs)
