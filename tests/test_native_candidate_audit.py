import hashlib
import os
import tempfile
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from remote_mcp_commander import native_candidate_audit as audit
from remote_mcp_commander.agent.windows_credential_acl import require_private_inheritable_sddl
from remote_mcp_commander.runtime_lock import RuntimeLockError

_SID = "S-1-5-21-123-456-789-1001"


def test_generated_acl_rejects_other_trustees():
    prefix = f"O:{_SID}G:SYD:AI(A;ID;FA;;;{_SID})(A;ID;FA;;;SY)"
    audit._require_generated_acl(prefix, _SID)
    with pytest.raises(PermissionError):
        audit._require_generated_acl(prefix + "(A;ID;FA;;;WD)", _SID)
    with pytest.raises(PermissionError):
        audit._require_generated_acl(prefix + f"(D;;FA;;;{_SID})", _SID)


@pytest.mark.skipif(os.name != "posix", reason="POSIX native inventory")
def test_posix_inventory_hash_and_permissions():
    if os.getuid() == 0:
        pytest.skip("ordinary user required")
    with tempfile.TemporaryDirectory(dir=Path.home()) as raw:
        root = Path(raw)
        file = root / "fixture"
        file.write_bytes(b"fixture")
        first = audit._inventory(root)
        assert first["fixture"]["sha256"] == hashlib.sha256(b"fixture").hexdigest()
        file.write_bytes(b"changed")
        assert first != audit._inventory(root)
        file.chmod(0o666)
        with pytest.raises(PermissionError):
            audit._inventory(root)


def test_signed_payload_matches_and_unexpected_file_rejected(tmp_path):
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    name = "fixture-1.0-py3-none-any.whl"
    with zipfile.ZipFile(wheelhouse / name, "w") as archive:
        archive.writestr("fixture/__init__.py", b"fixture")
        archive.writestr("fixture-1.0.dist-info/RECORD", b"")
    lock = SimpleNamespace(wheels=[SimpleNamespace(filename=name)])
    _, site = audit._venv_layout(tmp_path / "venv")
    prefix = site.relative_to(tmp_path).as_posix() + "/"
    key = prefix + "fixture/__init__.py"
    records = {key: {
        "kind": "file", "size": 7, "sha256": hashlib.sha256(b"fixture").hexdigest(),
    }}
    assert audit._signed_payloads(tmp_path, wheelhouse, lock, records) == 1
    records[key]["sha256"] = "0" * 64
    with pytest.raises(RuntimeLockError, match="hash mismatch"):
        audit._signed_payloads(tmp_path, wheelhouse, lock, records)
    records[key]["sha256"] = hashlib.sha256(b"fixture").hexdigest()
    records[prefix + "unexpected.py"] = {"kind": "file"}
    with pytest.raises(RuntimeLockError, match="unexpected"):
        audit._signed_payloads(tmp_path, wheelhouse, lock, records)


def test_private_inheritance_is_explicit_and_restricted():
    prefix = f"O:{_SID}G:SYD:P(A;OICI;FA;;;{_SID})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    require_private_inheritable_sddl(prefix, _SID)
    for invalid in (
        prefix.replace("OICI", ""),
        prefix.replace("D:P", "D:AI"),
        prefix + "(A;OICI;FA;;;WD)",
        prefix.replace("OICI", "OICIIO"),
    ):
        with pytest.raises(PermissionError):
            require_private_inheritable_sddl(invalid, _SID)
    with pytest.raises(PermissionError):
        audit._require_generated_acl(f"O:{_SID}G:SYD:AI(A;OICIIO;FA;;;{_SID})", _SID)


def test_generated_admin_owner_requires_exact_user_ace():
    descriptor = f"O:BAG:SYD:(A;ID;FA;;;{_SID})(A;ID;FA;;;BA)"
    audit._require_generated_acl(descriptor, _SID)
    with pytest.raises(PermissionError):
        audit._require_generated_acl("O:BAG:SYD:(A;ID;FA;;;BA)", _SID)
    with pytest.raises(PermissionError):
        audit._require_generated_acl(descriptor.replace("O:BA", "O:SY"), _SID)
    with pytest.raises(PermissionError):
        audit._require_generated_acl(descriptor + "(A;ID;FA;;;WD)", _SID)
