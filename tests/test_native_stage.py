import hashlib
import os
import tempfile
from pathlib import Path

import pytest

from remote_mcp_commander import native_stage
from remote_mcp_commander.runtime_lock import RuntimeLockError


def test_stage_separation(tmp_path):
    inputs = tuple(tmp_path / name for name in ("p", "r", "pk", "rk"))
    for path in inputs:
        path.mkdir()
    native_stage._check_separation(tmp_path / "stage", inputs)
    for path in (inputs[0], inputs[0] / "nested", tmp_path):
        with pytest.raises(PermissionError):
            native_stage._check_separation(path, inputs)


def test_stream_copy_hash_and_size(tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"fixture")
    chunks = []
    digest = hashlib.sha256(b"fixture").hexdigest()
    native_stage._copy_checked(source, chunks.append, 7, digest)
    assert b"".join(chunks) == b"fixture"
    with pytest.raises(RuntimeLockError):
        native_stage._copy_checked(source, chunks.append, 6, digest)
    with pytest.raises(RuntimeLockError):
        native_stage._copy_checked(source, chunks.append, 7, "0" * 64)


@pytest.mark.skipif(os.name != "posix", reason="POSIX stage file creation")
def test_private_stage_file_is_create_only():
    if os.getuid() == 0:
        pytest.skip("ordinary POSIX user required")
    with tempfile.TemporaryDirectory(dir=Path.home()) as raw:
        parent = Path(raw)
        source = parent / "source"
        source.write_bytes(b"fixture")
        target = parent / "staged"
        digest = hashlib.sha256(b"fixture").hexdigest()
        native_stage._posix_copy(source, target, 7, digest)
        assert target.read_bytes() == b"fixture"
        assert target.stat().st_mode & 0o777 == 0o400
        with pytest.raises(FileExistsError):
            native_stage._posix_copy(source, target, 7, digest)
        assert target.read_bytes() == b"fixture"


def test_cli_failure_never_reports_ready(monkeypatch):
    def deny(**kwargs):
        raise PermissionError("private detail")

    monkeypatch.setattr(native_stage, "stage_runtime", deny)
    result = native_stage.stage_runtime_cli()
    assert not result["ok"] and not result["activated"]
    assert "private detail" not in repr(result)
