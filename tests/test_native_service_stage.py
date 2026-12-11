import hashlib
import os
import tempfile
from pathlib import Path

import pytest

from remote_mcp_commander import native_service_stage as service
from remote_mcp_commander.runtime_lock import RuntimeLockError


@pytest.mark.skipif(os.name != "posix", reason="POSIX protected definition fixture")
def test_create_only_and_verify_service_definition(monkeypatch):
    if os.getuid() == 0:
        pytest.skip("ordinary user required")
    with tempfile.TemporaryDirectory(dir=Path.home()) as raw:
        directory = Path(raw) / "service"
        content = b"[Unit]\nRefuseManualStart=yes\n"
        name = "remote-mcp-agent.service"
        monkeypatch.setattr(service, "_definition", lambda **kwargs: (name, content))
        result = service.prepare_service_definition(service_directory=directory)
        assert result["definition_sha256"] == hashlib.sha256(content).hexdigest()
        assert not result["registered"] and not result["activation_ready"]
        assert service.verify_service_definition(
            service_directory=directory,
        )["status"] == "disabled_definition_verified"
        with pytest.raises(OSError):
            service.prepare_service_definition(service_directory=directory)
        (directory / name).chmod(0o600)
        (directory / name).write_bytes(b"changed")
        with pytest.raises(RuntimeLockError, match="definition mismatch"):
            service.verify_service_definition(service_directory=directory)


def test_rejected_review_does_not_create_service_directory(tmp_path, monkeypatch):
    def fail(**kwargs):
        raise RuntimeLockError("private detail")

    monkeypatch.setattr(service, "_definition", fail)
    directory = tmp_path / "service"
    result = service.service_definition_cli(verify=False, service_directory=directory)
    assert not result["ok"] and not result["registered"] and not result["activated"]
    assert not directory.exists()
    assert "private detail" not in repr(result)
