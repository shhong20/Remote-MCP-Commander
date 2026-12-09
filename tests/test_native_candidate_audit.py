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


@pytest.mark.parametrize("rewrite", [False, True], ids=["raw-script", "pip-shebang"])
def test_windows_signed_pywin32_script_relocation(tmp_path, monkeypatch, rewrite):
    launcher = tmp_path / "venv" / "Scripts" / "python.exe"
    site = tmp_path / "venv" / "Lib" / "site-packages"
    monkeypatch.setattr(audit, "_venv_layout", lambda root: (launcher, site))
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    name = "pywin32-312-cp311-cp311-win_amd64.whl"
    member = "pywin32-312.data/scripts/pywin32_postinstall.py"
    body = b"print('fixture')\n"
    original = b"#!python\n" + body if rewrite else body
    installed = b"#!" + os.fsencode(launcher) + b"\r\n" + body if rewrite else body
    with zipfile.ZipFile(wheelhouse / name, "w") as archive:
        archive.writestr(member, original)
    lock = SimpleNamespace(wheels=[SimpleNamespace(filename=name)])
    key = "venv/Scripts/pywin32_postinstall.py"
    records = {key: {
        "kind": "file", "size": len(installed),
        "sha256": hashlib.sha256(installed).hexdigest(),
    }}
    assert audit._signed_payloads(tmp_path, wheelhouse, lock, records) == 1
    with pytest.raises(RuntimeLockError, match="missing or size mismatch"):
        audit._signed_payloads(tmp_path, wheelhouse, lock, {})
    records[key]["size"] += 1
    with pytest.raises(RuntimeLockError, match="size mismatch"):
        audit._signed_payloads(tmp_path, wheelhouse, lock, records)
    records[key]["size"] -= 1
    records[key]["sha256"] = "0" * 64
    with pytest.raises(RuntimeLockError, match="hash mismatch"):
        audit._signed_payloads(tmp_path, wheelhouse, lock, records)


@pytest.mark.parametrize("member", [
    "pywin32-312.data/data/pywin32_postinstall.py",
    "other-312.data/scripts/pywin32_postinstall.py",
    "pywin32-312.data/scripts/python.exe",
    "pywin32-312.data/scripts/nested/pywin32_postinstall.py",
    "pywin32-312.data/scripts/../pywin32_postinstall.py",
])
def test_unsupported_wheel_relocation_remains_rejected(tmp_path, monkeypatch, member):
    launcher = tmp_path / "venv" / "Scripts" / "python.exe"
    site = tmp_path / "venv" / "Lib" / "site-packages"
    monkeypatch.setattr(audit, "_venv_layout", lambda root: (launcher, site))
    name = "pywin32-312-cp311-cp311-win_amd64.whl"
    with zipfile.ZipFile(tmp_path / name, "w") as archive:
        archive.writestr(member, b"fixture")
    lock = SimpleNamespace(wheels=[SimpleNamespace(filename=name)])
    with pytest.raises(RuntimeLockError, match="unsupported signed wheel"):
        audit._signed_payloads(tmp_path, tmp_path, lock, {})
