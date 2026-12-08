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
        + " --hash=sha256:" + "a" * 64 + "\n"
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
