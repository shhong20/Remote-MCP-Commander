import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_directory_batch as engine


def test_batch_execution_requires_maintenance(tmp_path: Path) -> None:
    with pytest.raises(PermissionError, match="maintenance"):
        engine.create_directory_path(None, tmp_path)
    with pytest.raises(PermissionError, match="maintenance"):
        engine.execute_tree_copy(None, tmp_path)


@pytest.mark.skipif(os.name != "nt", reason="Windows native directory batch")
def test_recursive_creation_plan_and_execution(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "one" / "둘" / "three"
    plan = engine.plan_directory_path(str(target), root)
    assert len(plan.missing) == 3 and not target.exists()
    created = engine.create_directory_path(plan, root, exclusive_maintenance=True)
    assert len(created) == 3 and target.is_dir()
    with pytest.raises(FileExistsError):
        engine.create_directory_path(plan, root, exclusive_maintenance=True)


@pytest.mark.skipif(os.name != "nt", reason="Windows native directory batch")
def test_creation_plan_rejects_collision_and_depth(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "one" / "two"
    plan = engine.plan_directory_path(str(target), root)
    (root / "one").mkdir()
    with pytest.raises(PermissionError, match="plan changed"):
        engine.create_directory_path(plan, root, exclusive_maintenance=True)
    assert not target.exists()
    deep = root.joinpath(*[f"level{i}" for i in range(9)])
    with pytest.raises(ValueError, match="levels"):
        engine.plan_directory_path(str(deep), root)


@pytest.mark.skipif(os.name != "nt", reason="Windows native directory batch")
def test_tree_copy_creates_new_tree_and_preserves_source(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    source = root / "source"
    child = source / "하위"
    child.mkdir(parents=True)
    (source / "empty").mkdir()
    (source / "a.bin").write_bytes(b"\x00\xff")
    (child / "b.txt").write_bytes(b"original")
    target = root / "target"
    plan = engine.plan_tree_copy(str(source), str(target), root)
    assert plan.total_bytes == 10 and not target.exists()
    assert engine.execute_tree_copy(plan, root, exclusive_maintenance=True) == 2
    assert (target / "a.bin").read_bytes() == b"\x00\xff"
    assert (target / "하위" / "b.txt").read_bytes() == b"original"
    assert (target / "empty").is_dir()
    assert (child / "b.txt").read_bytes() == b"original"
    with pytest.raises(FileExistsError):
        engine.execute_tree_copy(plan, root, exclusive_maintenance=True)


@pytest.mark.skipif(os.name != "nt", reason="Windows native directory batch")
def test_tree_copy_rejects_stale_manifest_and_reserved_names(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    source = root / "source"
    source.mkdir(parents=True)
    file = source / "a.txt"
    file.write_bytes(b"original")
    target = root / "target"
    plan = engine.plan_tree_copy(str(source), str(target), root)
    file.write_bytes(b"changed")
    with pytest.raises(PermissionError, match="plan changed"):
        engine.execute_tree_copy(plan, root, exclusive_maintenance=True)
    assert not target.exists()
    with pytest.raises(PermissionError, match="disjoint"):
        engine.plan_tree_copy(str(source), str(source / "child"), root)
    (source / ".remote-mcp-quarantine-a.file").write_bytes(b"reserved")
    with pytest.raises(PermissionError, match="reserved"):
        engine.plan_tree_copy(str(source), str(target), root)


@pytest.mark.skipif(os.name != "nt", reason="Windows native directory batch")
def test_tree_copy_refuses_truncated_enumeration(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    source = root / "source"
    source.mkdir(parents=True)
    for i in range(65):
        (source / f"{i}.txt").touch()
    target = root / "target"
    with pytest.raises((PermissionError, ValueError)):
        engine.plan_tree_copy(str(source), str(target), root)
    assert not target.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows native directory batch")
def test_tree_copy_stops_without_deleting_partial_destination(monkeypatch, tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    source = root / "source"
    source.mkdir(parents=True)
    (source / "a.txt").write_bytes(b"original")
    target = root / "target"
    plan = engine.plan_tree_copy(str(source), str(target), root)

    def fail(*args, **kwargs):
        raise OSError("simulated file copy failure")

    monkeypatch.setattr(engine, "copy_verified_windows_file", fail)
    with pytest.raises(OSError, match="simulated"):
        engine.execute_tree_copy(plan, root, exclusive_maintenance=True)
    assert target.is_dir() and (source / "a.txt").read_bytes() == b"original"
