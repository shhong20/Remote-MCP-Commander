import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent.windows_replacement import (
    MAX_REPLACEMENT_BYTES,
    WindowsReplacementPreparation,
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_replacement_rejects_invalid_bounds(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="size"):
        WindowsReplacementPreparation(
            str(tmp_path / "original"), tmp_path, expected_sha256="0" * 64,
            size=MAX_REPLACEMENT_BYTES + 1, sha256="0" * 64,
        )
    with pytest.raises(ValueError, match="SHA-256"):
        WindowsReplacementPreparation(
            str(tmp_path / "original"), tmp_path, expected_sha256="invalid",
            size=0, sha256="0" * 64,
        )


@pytest.mark.skipif(os.name != "nt", reason="Windows native replacement preparation")
def test_replacement_candidate_preserves_and_pins_original(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "한글.txt"
    old, new = b"original", b"replacement"
    target.write_bytes(old)
    with WindowsReplacementPreparation(
        str(target), root, expected_sha256=_sha(old), size=len(new), sha256=_sha(new),
    ) as replacement:
        with pytest.raises(OSError):
            target.write_bytes(b"unexpected")
        assert replacement.write(0, new) == len(new)
        candidate = replacement.finish()
    assert target.read_bytes() == old
    assert candidate.original_path == str(target)
    assert candidate.original_sha256 == _sha(old)
    assert candidate.original_identity.size == len(old)
    assert candidate.candidate_sha256 == _sha(new)
    assert Path(candidate.candidate_path).read_bytes() == new
    assert not list(root.glob(".remote-mcp-stage-*"))
    target.write_bytes(b"released")


@pytest.mark.skipif(os.name != "nt", reason="Windows native replacement preparation")
def test_replacement_denies_stale_hash_and_cleans_bad_candidate(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "original.txt"
    target.write_bytes(b"old")
    with pytest.raises(ValueError, match="original SHA-256"):
        WindowsReplacementPreparation(
            str(target), root, expected_sha256=_sha(b"stale"), size=3, sha256=_sha(b"new"),
        )
    assert not list(root.glob(".remote-mcp-*"))
    with WindowsReplacementPreparation(
        str(target), root, expected_sha256=_sha(b"old"), size=3, sha256=_sha(b"new"),
    ) as replacement:
        replacement.write(0, b"bad")
        with pytest.raises(ValueError, match="SHA-256"):
            replacement.finish()
    assert target.read_bytes() == b"old"
    assert not list(root.glob(".remote-mcp-*"))


@pytest.mark.skipif(os.name != "nt", reason="Windows native replacement preparation")
def test_replacement_cancel_and_hardlink_rejection(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "original.txt"
    target.write_bytes(b"old")
    with WindowsReplacementPreparation(
        str(target), root, expected_sha256=_sha(b"old"), size=3, sha256=_sha(b"new"),
    ) as replacement:
        replacement.write(0, b"n")
    assert target.read_bytes() == b"old"
    assert not list(root.glob(".remote-mcp-*"))
    alias = root / "alias.txt"
    os.link(target, alias)
    with pytest.raises(PermissionError):
        WindowsReplacementPreparation(
            str(alias), root, expected_sha256=_sha(b"old"), size=3, sha256=_sha(b"new"),
        )
    assert target.read_bytes() == b"old" and alias.read_bytes() == b"old"
    assert not list(root.glob(".remote-mcp-*"))
