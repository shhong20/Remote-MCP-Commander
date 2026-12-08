import hashlib
import os
import tempfile
from pathlib import Path

import pytest

from remote_mcp_commander import native_install_review as review
from remote_mcp_commander.runtime_lock import RuntimeLockError


@pytest.mark.skipif(os.name != "posix", reason="POSIX protected record fixture")
def test_create_only_and_reverify(monkeypatch):
    if os.getuid() == 0:
        pytest.skip("ordinary user required")
    with tempfile.TemporaryDirectory(dir=Path.home()) as raw:
        state = Path(raw) / "review"
        payload = b'{"activated":false}\n'
        monkeypatch.setattr(review, "_review_payload", lambda **kwargs: payload)
        result = review.prepare_installation_review(state_directory=state)
        assert result["ok"] and not result["activation_ready"]
        digest = hashlib.sha256(payload).hexdigest()
        assert result["review_sha256"] == digest
        assert (state / "review.json").stat().st_mode & 0o777 == 0o400
        assert review.verify_installation_review(
            state_directory=state, expected_review_sha256=digest,
        )["status"] == "review_verified"
        with pytest.raises(OSError):
            review.prepare_installation_review(state_directory=state)
        with pytest.raises(RuntimeLockError):
            review.verify_installation_review(
                state_directory=state, expected_review_sha256="0" * 64,
            )
        (state / "unexpected").write_bytes(b"change")
        with pytest.raises(RuntimeLockError):
            review.verify_installation_review(
                state_directory=state, expected_review_sha256=digest,
            )


def test_failed_preflight_leaves_no_record(tmp_path, monkeypatch):
    state = tmp_path / "review"

    def fail(**kwargs):
        raise RuntimeLockError("private detail")

    monkeypatch.setattr(review, "_review_payload", fail)
    result = review.installation_review_cli(verify=False, state_directory=state)
    assert not result["ok"] and not result["activated"]
    assert not state.exists()
    assert "private detail" not in repr(result)
