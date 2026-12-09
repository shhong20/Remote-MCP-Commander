import os
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from remote_mcp_commander import native_candidate
from remote_mcp_commander.runtime_lock import LockedWheel, RuntimeLockError


def fixture_lock():
    wheel = LockedWheel(
        name="fixture", normalized_name="fixture", version="1.0",
        filename="fixture-1.0-py3-none-any.whl", sha256="a" * 64, size=1,
        tags=["py3-none-any"],
    )
    return SimpleNamespace(wheels=[wheel])


def test_exact_hash_requirements(tmp_path):
    result = native_candidate._requirements(tmp_path, fixture_lock())
    assert result == (
        (tmp_path / "fixture-1.0-py3-none-any.whl").as_uri()
        + "#sha256=" + "a" * 64 + " --hash=sha256:" + "a" * 64 + "\n"
    )


def test_metadata_does_not_execute_pth(tmp_path):
    info = tmp_path / "fixture-1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: fixture\nVersion: 1.0\n\n",
        encoding="utf-8",
    )
    (tmp_path / "fixture.pth").write_text("import missing_module\n", encoding="utf-8")
    native_candidate._installed_metadata(tmp_path, fixture_lock())
    (info / "METADATA").write_text("Name: fixture\nVersion: 9.0\n", encoding="utf-8")
    with pytest.raises(RuntimeLockError):
        native_candidate._installed_metadata(tmp_path, fixture_lock())


def test_candidate_failure_reports_no_activation(monkeypatch):
    def deny(**kwargs):
        raise PermissionError("private detail")

    monkeypatch.setattr(native_candidate, "install_runtime_candidate", deny)
    result = native_candidate.install_candidate_cli()
    assert not result["ok"] and not result["activated"]
    assert "private detail" not in repr(result)


@pytest.mark.skipif(os.name != "posix", reason="POSIX native candidate protection")
def test_new_candidate_protection_is_handle_scoped():
    if os.getuid() == 0:
        pytest.skip("ordinary user required")
    with tempfile.TemporaryDirectory(dir=Path.home()) as raw:
        root = Path(raw)
        candidate = root / "candidate"
        candidate.mkdir(mode=0o700)
        file = candidate / "fixture"
        file.write_bytes(b"fixture")
        file.chmod(0o775)
        native_candidate._protect_posix_candidate(candidate)
        assert file.stat().st_mode & 0o777 == 0o700
        external = root / "external"
        external.write_bytes(b"external")
        external.chmod(0o644)
        os.link(external, candidate / "hard")
        with pytest.raises(PermissionError):
            native_candidate._protect_posix_candidate(candidate)
        assert external.stat().st_mode & 0o777 == 0o644
        assert external.read_bytes() == b"external"
