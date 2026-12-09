"""Read-only integrity audit of an installed, non-activated candidate."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import zipfile
from pathlib import Path, PurePosixPath

from remote_mcp_commander.agent.windows_credential_acl import (
    _numeric_sid,
    current_user_sid,
    require_private_sddl,
)
from remote_mcp_commander.agent.windows_file_handles import (
    _final_path,
    _identity,
    _kernel32,
    _open_handle,
    _read_prefix,
)
from remote_mcp_commander.agent.windows_paths import resolve_existing_windows_path
from remote_mcp_commander.agent.windows_security_metadata import (
    require_default_stream_only,
    security_descriptor_sddl,
)
from remote_mcp_commander.native_candidate import _installed_metadata, _venv_layout
from remote_mcp_commander.native_stage import _check_separation, _guard
from remote_mcp_commander.runtime_lock import (
    WHEELHOUSE_DIRNAME,
    RuntimeLockError,
    _verify_runtime_inputs,
    inspect_runtime_target,
)
from remote_mcp_commander.runtime_signing import (
    RuntimeSigningError,
    _assert_lock_signature_unchanged,
    _verify_lock_signature,
)

_MAX_ENTRIES = 50_000
_MAX_BYTES = 4 * 1024**3
_CHUNK = 1024**2
_GENERATED = {"RECORD", "INSTALLER", "REQUESTED", "direct_url.json"}


def _require_generated_acl(sddl: str, sid: str) -> None:
    """Only explicit/inherited allow ACEs for the user and OS administrators.

    This deliberately rejects unfamiliar masks, conditional ACEs and
    unrelated trustees. The private candidate root is checked separately.
    """
    match = re.fullmatch(r"O:([^:]+)G:([^:]+)D:(?:P|AI|AR)*((?:\([^()]*\))+)", sddl)
    if match is None:
        raise PermissionError("candidate ACL owner or DACL rejected")
    known = {"SY": "S-1-5-18", "BA": "S-1-5-32-544"}
    owner = known[match[1]] if match[1] in known else _numeric_sid(match[1])
    # Elevated Windows processes can assign Administrators as the default
    # owner. That group is already an explicitly trusted full-access trustee.
    # The candidate root and credential/trust inputs remain exact-user owned.
    if owner not in {sid, known["BA"]}:
        raise PermissionError("candidate ACL owner or DACL rejected")
    allowed = {sid, *known.values()}
    entries = list(re.finditer(
        r"\(A;((?:OI|CI|ID|NP|IO)*);(?:FA|0x1f01ff);;;([^();]+)\)", match[3],
    ))
    if "".join(item[0] for item in entries) != match[3]:
        raise PermissionError("candidate ACE format rejected")
    trustees = [known[item[2]] if item[2] in known else _numeric_sid(item[2]) for item in entries]
    effective = {trustee for item, trustee in zip(entries, trustees, strict=True)
                 if "IO" not in item[1]}
    if sid not in effective or any(item not in allowed for item in trustees):
        raise PermissionError("candidate ACL trustees rejected")


def _posix_record(path: Path, directory: bool, uid: int) -> tuple[int, str, str]:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    if directory:
        flags |= os.O_DIRECTORY
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        mode = stat.S_IMODE(before.st_mode)
        if (
            before.st_uid != uid or mode & 0o7022
            or not (stat.S_ISDIR(before.st_mode) if directory else stat.S_ISREG(before.st_mode))
            or (not directory and (before.st_nlink != 1 or before.st_size > _MAX_BYTES))
        ):
            raise PermissionError("candidate POSIX metadata rejected")
        digest = hashlib.sha256()
        size = 0
        if not directory:
            while data := os.read(fd, _CHUNK):
                size += len(data)
                if size > before.st_size:
                    raise RuntimeLockError("candidate file grew during audit")
                digest.update(data)
        after = os.fstat(fd)
        named = path.lstat()
        def key(info):
            return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid,
                    info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)
        if key(before) != key(after) or key(after) != key(named):
            raise RuntimeLockError("candidate file changed during audit")
        if not directory and size != before.st_size:
            raise RuntimeLockError("candidate file read incomplete")
        return size, digest.hexdigest() if not directory else "", f"{mode:04o}"
    finally:
        os.close(fd)


def _windows_record(path: Path, directory: bool, sid: str, root: bool):
    kernel = _kernel32()
    if resolve_existing_windows_path(str(path)).parts != path.parts:
        raise PermissionError("candidate path is not canonical")
    with _open_handle(kernel, path, directory=directory, read_security=True) as handle:
        before = _identity(kernel, handle)
        security = security_descriptor_sddl(handle)
        if root:
            require_private_sddl(security, sid)
        else:
            _require_generated_acl(security, sid)
        if (
            _final_path(kernel, handle).parts != path.parts
            or bool(before.attributes & stat.FILE_ATTRIBUTE_DIRECTORY) != directory
            or (not directory and (before.links != 1 or before.size > _MAX_BYTES))
        ):
            raise PermissionError("candidate Windows identity rejected")
        digest = hashlib.sha256()
        size = 0
        if not directory:
            require_default_stream_only(kernel, handle)
            while size < before.size:
                data = _read_prefix(kernel, handle, min(_CHUNK, before.size - size))
                if not data:
                    raise RuntimeLockError("candidate file read incomplete")
                size += len(data)
                digest.update(data)
            if _read_prefix(kernel, handle, 1):
                raise RuntimeLockError("candidate file grew during audit")
            require_default_stream_only(kernel, handle)
        if (
            _identity(kernel, handle) != before
            or security_descriptor_sddl(handle) != security
            or _final_path(kernel, handle).parts != path.parts
        ):
            raise RuntimeLockError("candidate Windows metadata changed")
        return size, digest.hexdigest() if not directory else "", hashlib.sha256(
            security.encode("utf-8"),
        ).hexdigest()


def _inventory(root: Path) -> dict:
    if not root.is_absolute() or root.resolve(strict=True).parts != root.parts:
        raise PermissionError("canonical absolute candidate required")
    if os.name == "nt":
        sid = current_user_sid()
        uid = None
    else:
        uid = os.getuid()
        sid = None
        if uid == 0 or uid != os.geteuid() or stat.S_IMODE(root.lstat().st_mode) != 0o700:
            raise PermissionError("private ordinary-user candidate required")
    records = {}
    total = 0

    def walk(path: Path, depth: int):
        nonlocal total
        if depth > 32 or len(records) >= _MAX_ENTRIES:
            raise RuntimeLockError("candidate inventory bounds exceeded")
        relative = path.relative_to(root).as_posix()
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            # CPython venv on 64-bit Linux creates this exact internal alias.
            if (
                sys.platform == "linux" and relative == "venv/lib64"
                and os.readlink(path) == "lib" and info.st_uid == uid
            ):
                records[relative] = {"kind": "internal_link", "target": "lib"}
                return
            raise PermissionError("unexpected candidate symlink")
        if getattr(info, "st_file_attributes", 0) & getattr(
            stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0,
        ):
            raise PermissionError("candidate reparse point rejected")
        directory = stat.S_ISDIR(info.st_mode)
        if not directory and not stat.S_ISREG(info.st_mode):
            raise PermissionError("unsupported candidate object")
        if os.name == "nt":
            size, digest, security = _windows_record(path, directory, sid, path == root)
        else:
            size, digest, security = _posix_record(path, directory, uid)
        total += size
        if total > _MAX_BYTES:
            raise RuntimeLockError("candidate byte bound exceeded")
        records[relative] = {
            "kind": "directory" if directory else "file", "size": size,
            "sha256": digest, "security": security,
        }
        if directory:
            names = sorted(item.name for item in path.iterdir())
            if len({name.casefold() for name in names}) != len(names):
                raise RuntimeLockError("ambiguous candidate filenames")
            for name in names:
                walk(path / name, depth + 1)
            if sorted(item.name for item in path.iterdir()) != names:
                raise RuntimeLockError("candidate directory membership changed")

    walk(root, 0)
    return records


def _signed_payloads(root: Path, wheelhouse: Path, lock, records: dict) -> int:
    """Compare installed wheel payloads to authenticated archive bytes.

    Only the explicitly supported Windows pywin32 script relocation is mapped.
    RECORD is rewritten by pip; generated metadata is inventoried separately.
    """
    launcher, site = _venv_layout(root / "venv")
    prefix = site.relative_to(root).as_posix() + "/"
    expected = set()
    generated = set()
    for wheel in lock.wheels:
        with zipfile.ZipFile(wheelhouse / wheel.filename) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                name = info.filename
                path = PurePosixPath(name)
                if (
                    not path.parts or path.is_absolute() or ".." in path.parts or "\\" in name
                    or any(":" in part or part.endswith((" ", ".")) for part in path.parts)
                    or path.as_posix() != name
                ):
                    raise RuntimeLockError("unsupported signed wheel install layout")
                if len(path.parts) == 2 and path.parts[0].endswith(".dist-info"):
                    if path.name == "RECORD":
                        generated.update(prefix + path.parts[0] + "/" + n for n in _GENERATED)
                        continue
                relocated = path.parts[0].endswith(".data")
                if relocated:
                    distribution, version, *_ = wheel.filename.split("-")
                    if (
                        launcher.name != "python.exe" or distribution != "pywin32"
                        or len(path.parts) != 3
                        or path.parts[0] != f"{distribution}-{version}.data"
                        or path.parts[1] != "scripts"
                        or path.name not in {"pywin32_postinstall.py", "pywin32_testall.py"}
                    ):
                        raise RuntimeLockError(
                            f"unsupported signed wheel relocation: {wheel.filename!r}, {name!r}",
                        )
                    key = (launcher.parent / path.name).relative_to(root).as_posix()
                else:
                    key = prefix + path.as_posix()
                if key in expected:
                    raise RuntimeLockError("overlapping signed wheel payload")
                expected.add(key)
                observed = records.get(key)
                if not observed or observed["kind"] != "file":
                    raise RuntimeLockError("signed installed payload missing or size mismatch")
                digest = hashlib.sha256()
                expected_size = info.file_size
                with archive.open(info) as stream:
                    if relocated:
                        # pip rewrites only a leading #!python script marker.
                        # Bind the result to the exact candidate interpreter.
                        first = stream.readline(_CHUNK)
                        if first.startswith(b"#!python"):
                            if len(first) == _CHUNK and not first.endswith(b"\n"):
                                raise RuntimeLockError("signed script marker exceeds bound")
                            rewritten = b"#!" + os.fsencode(launcher) + b"\r\n"
                            expected_size += len(rewritten) - len(first)
                            first = rewritten
                        digest.update(first)
                    while data := stream.read(_CHUNK):
                        digest.update(data)
                if observed["size"] != expected_size:
                    raise RuntimeLockError("signed installed payload missing or size mismatch")
                if digest.hexdigest() != observed["sha256"]:
                    raise RuntimeLockError("signed installed payload hash mismatch")
    for key, item in records.items():
        if (
            key.startswith(prefix) and item["kind"] == "file"
            and key not in expected and key not in generated
        ):
            raise RuntimeLockError("unexpected installed site-packages file")
    return len(expected)


def audit_candidate(
    *, destination: Path, runtime_bundle: Path, package_bundle: Path,
    trusted_package_keys: Path, trusted_runtime_keys: Path,
    expected_inventory_sha256: str | None = None,
) -> dict:
    """Read-only audit. The inventory digest is local evidence, not a signature."""
    sources = (package_bundle, runtime_bundle, trusted_package_keys, trusted_runtime_keys)
    _check_separation(destination, sources)
    with _guard(*sources):
        resolved, signature, digest = _verify_lock_signature(runtime_bundle, trusted_runtime_keys)
        lock, _ = _verify_runtime_inputs(
            runtime_bundle=resolved, package_bundle=package_bundle,
            trusted_package_keys=trusted_package_keys,
            current_target=inspect_runtime_target(sys.executable),
        )
        records = _inventory(destination)
        _, site = _venv_layout(destination / "venv")
        _installed_metadata(site, lock)
        count = _signed_payloads(destination, resolved / WHEELHOUSE_DIRNAME, lock, records)
        if _inventory(destination) != records:
            raise RuntimeLockError("candidate changed during verification")
        _assert_lock_signature_unchanged(resolved, signature, digest)
        evidence = hashlib.sha256(json.dumps(
            {"lock_sha256": digest, "entries": records}, sort_keys=True,
            separators=(",", ":"), ensure_ascii=True,
        ).encode()).hexdigest()
        if expected_inventory_sha256 is not None and evidence != expected_inventory_sha256:
            raise RuntimeLockError("candidate inventory digest mismatch")
    return {
        "ok": True, "status": "audited_candidate", "activated": False,
        "activation_ready": False, "install_ready": False,
        "inventory_sha256": evidence, "lock_sha256": digest,
        "package_version": lock.package_version,
        "inventory_entries": len(records), "signed_payload_files": count,
        "baseline_matched": expected_inventory_sha256 is not None,
    }


def audit_candidate_cli(**kwargs) -> dict:
    try:
        return audit_candidate(**kwargs)
    except (OSError, ValueError, RuntimeLockError, RuntimeSigningError, zipfile.BadZipFile):
        return {"ok": False, "status": "rejected_or_requires_local_review", "activated": False}
