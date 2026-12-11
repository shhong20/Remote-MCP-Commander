"""Explicit hosted CI qualification using official CPython source bytes.

Network acquisition is performed outside this test. This does not build or
install Python, attest the running interpreter, or authorize activation.
"""
import os
from pathlib import Path

import pytest

from remote_mcp_commander.native_python_publisher import verify_cpython_source_publisher
from remote_mcp_commander.runtime_lock import RuntimeLockError

_NAME = "Python-3.11.18.tgz"
_SHA256 = "5f62711b12470fd435f83f1451c1b1ef4a179aebc715c716874b0967567d814e"

pytestmark = pytest.mark.skipif(
    os.environ.get("GITHUB_ACTIONS") != "true"
    or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
    or os.environ.get("COMMANDER_CI_PUBLISHER") != "1",
    reason="explicit hosted CI publisher qualification",
)


def test_real_cpython_publisher(tmp_path):
    root = Path(os.environ["COMMANDER_CI_PUBLISHER_INPUT"]).resolve(strict=True)
    artifact = root / _NAME
    bundle = root / (_NAME + ".sigstore")
    result = verify_cpython_source_publisher(
        artifact=artifact, bundle=bundle, expected_artifact_sha256=_SHA256,
    )
    assert result["publisher_signature_verified"] is True
    assert result["artifact_sha256"] == _SHA256
    assert not result["interpreter_provenance"] and not result["activation_ready"]
    print("REAL_CPYTHON_SOURCE_PUBLISHER_PASS", flush=True)

    # Check the real signature verification path, not just the SHA-256 gate.
    import hashlib

    bad = tmp_path.resolve() / _NAME
    raw = artifact.read_bytes()
    changed = bytes([raw[0] ^ 1]) + raw[1:]
    bad.write_bytes(changed)
    with pytest.raises(RuntimeLockError, match="signature verification failed"):
        verify_cpython_source_publisher(
            artifact=bad, bundle=bundle,
            expected_artifact_sha256=hashlib.sha256(changed).hexdigest(),
        )
    print("REAL_CPYTHON_TAMPERED_SOURCE_REJECTED", flush=True)
