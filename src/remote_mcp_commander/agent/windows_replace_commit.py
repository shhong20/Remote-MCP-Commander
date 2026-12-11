"""Local maintenance-only Windows replacement experiment; no remote handler."""
from __future__ import annotations

import ctypes
import hashlib
import os
import stat
from contextlib import ExitStack, contextmanager
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_file_handles import (
    _final_path,
    _identity,
    _kernel32,
    _open_handle,
    _read_prefix,
)
from remote_mcp_commander.agent.windows_new_upload import _RenameInfo
from remote_mcp_commander.agent.windows_paths import resolve_existing_windows_path
from remote_mcp_commander.agent.windows_recovery_journal import (
    RecoveryJournal,
    RecoveryRecord,
    _snapshot_metadata,
)
from remote_mcp_commander.agent.windows_security_metadata import (
    require_default_stream_only,
    security_descriptor_sddl,
)

# Only ordinary archive/normal attribute combinations are accepted in this prototype.
_ALLOWED_ATTRIBUTES = 0x20 | 0x80


@dataclass(frozen=True)
class ReplacementInspection:
    original: str
    recovery: str
    candidate: str
    native_backup: str


def native_backup_path(record: RecoveryRecord) -> Path:
    return Path(record.original).parent / (
        ".remote-mcp-native-" + record.transaction_id + ".backup"
    )


def _require_root(record: RecoveryRecord, configured_root: Path) -> Path:
    RecoveryJournal._validate(record)
    root = resolve_existing_windows_path(str(configured_root))
    if str(root) != record.root or root == root.parent or not root.is_dir():
        raise PermissionError("replacement root does not match configured directory")
    return root


def _classify(path: Path, record: RecoveryRecord, root: Path, *, check_original=False) -> str:
    try:
        _, identity, digest, security = _snapshot_metadata(str(path), root)
        if security != record.security_sha256 or identity.attributes & ~_ALLOWED_ATTRIBUTES:
            return "changed"
        if digest == record.original_sha256:
            if check_original and (
                identity.volume != record.volume or str(identity.index) != record.file_index
            ):
                return "changed"
            return "original"
        if digest == record.candidate_sha256 and identity.size == record.candidate_size:
            return "replacement"
        return "changed"
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError, RuntimeError):
        return "unavailable"


def _verification_reason(path: Path, record: RecoveryRecord, root: Path) -> str:
    """Distinguish verification failures without logging security descriptors or data."""
    try:
        _, identity, digest, security = _snapshot_metadata(str(path), root)
        reasons = []
        if security != record.security_sha256:
            reasons.append("security_descriptor")
        if identity.attributes & ~_ALLOWED_ATTRIBUTES:
            reasons.append(f"attributes_0x{identity.attributes:08x}")
        if digest != record.candidate_sha256:
            reasons.append("content_digest")
        if identity.size != record.candidate_size:
            reasons.append("content_size")
        return ",".join(reasons) or "no_mismatch_on_reinspection"
    except (OSError, ValueError, RuntimeError) as exc:
        return type(exc).__name__


def inspect_replacement(record: RecoveryRecord, configured_root: Path) -> ReplacementInspection:
    """Inspect actual files, without deleting, renaming, or restoring any file."""
    root = _require_root(record, configured_root)
    return ReplacementInspection(
        _classify(Path(record.original), record, root),
        _classify(record.backup, record, root),
        _classify(record.candidate, record, root),
        _classify(native_backup_path(record), record, root),
    )


@contextmanager
def _open_rename_source(kernel, path: Path, record: RecoveryRecord, *, original: bool):
    """Pin the exact validated source with read/delete access and no write sharing."""
    handle = kernel.CreateFileW(
        str(path), 0x80010000, 1, None, 3, 0x00200000, None,
    )
    if handle is None or handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        identity = _identity(kernel, handle)
        if (
            _final_path(kernel, handle).parts != path.parts
            or identity.volume != record.volume or identity.links != 1
            or identity.attributes & ~_ALLOWED_ATTRIBUTES
            or identity.size > 16 * 1048576
        ):
            raise PermissionError("rename source is outside verified file scope")
        if original and str(identity.index) != record.file_index:
            raise PermissionError("original rename identity changed")
        if not original and identity.size != record.candidate_size:
            raise PermissionError("candidate rename size changed")
        require_default_stream_only(kernel, handle)
        security = security_descriptor_sddl(handle)
        if hashlib.sha256(security.encode()).hexdigest() != record.security_sha256:
            raise PermissionError("rename source security changed")
        data = _read_prefix(kernel, handle, identity.size)
        expected = record.original_sha256 if original else record.candidate_sha256
        if len(data) != identity.size or hashlib.sha256(data).hexdigest() != expected:
            raise PermissionError("rename source content changed")
        if (
            _identity(kernel, handle) != identity
            or _final_path(kernel, handle).parts != path.parts
            or security_descriptor_sddl(handle) != security
        ):
            raise PermissionError("rename source changed during verification")
        yield handle
    finally:
        if not kernel.CloseHandle(handle):
            raise ctypes.WinError(ctypes.get_last_error())


def _rename_no_replace(kernel, handle: int, target: Path) -> None:
    """Rename one pinned file, never replacing an existing target."""
    encoded = str(target).encode("utf-16-le")
    offset = _RenameInfo.name.offset
    buffer = ctypes.create_string_buffer(
        max(ctypes.sizeof(_RenameInfo), offset + len(encoded) + 2)
    )
    info = _RenameInfo.from_buffer(buffer)
    info.flags = 0
    info.root = None
    info.name_bytes = len(encoded)
    ctypes.memmove(ctypes.addressof(buffer) + offset, encoded, len(encoded))
    rename = kernel.SetFileInformationByHandle
    rename.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    rename.restype = wintypes.BOOL
    if not rename(handle, 3, buffer, len(buffer)):
        raise ctypes.WinError(ctypes.get_last_error())
    if _final_path(kernel, handle).parts != target.parts:
        raise PermissionError("native rename destination mismatch")


def _replace_native(
    original: Path, candidate: Path, backup: Path, *, record: RecoveryRecord,
) -> None:
    # Same-directory, same-volume renames avoid ReplaceFileW's DACL merge.
    # The first move preserves the original file object. The second move is
    # create-only: a new arrival at the original path is never overwritten.
    # This pair is NOT an atomic replacement; the journal records uncertainty.
    if not original.parent == candidate.parent == backup.parent:
        raise PermissionError("replacement artifacts must share one directory")
    kernel = _kernel32()
    with (
        _open_rename_source(kernel, original, record, original=True) as original_handle,
        _open_rename_source(kernel, candidate, record, original=False) as candidate_handle,
    ):
        _rename_no_replace(kernel, original_handle, backup)
        _rename_no_replace(kernel, candidate_handle, original)


def commit_local_replacement(
    journal: RecoveryJournal,
    transaction_id: str,
    configured_root: Path,
    *,
    exclusive_maintenance: bool = False,
    expected_record: RecoveryRecord | None = None,
) -> ReplacementInspection:
    """Experimental replacement in an externally quiesced, protected workspace.

    The caller must ensure no other process can change files in this workspace.
    The explicit flag documents that precondition; it does not enforce it.
    The two create-only renames are not an atomic compare-and-swap. Never expose
    this function as an MCP or Gateway operation. Failure preserves artifacts
    for manual investigation and never automatically retries or restores.
    """
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    if os.name != "nt":
        raise OSError("native Windows replacement unavailable")
    record = journal.get(transaction_id)
    if expected_record is not None and record != expected_record:
        raise PermissionError("replacement record changed since local authorization")
    if record.state != "prepared":
        raise ValueError("replacement transaction is not prepared")
    if record.original_sha256 == record.candidate_sha256:
        raise ValueError("replacement content is unchanged")
    root = _require_root(record, configured_root)
    original = Path(record.original)
    parent = resolve_existing_windows_path(str(original.parent))
    if parent.parts[:len(root.parts)] != root.parts:
        raise PermissionError("replacement parent is outside configured root")
    backup = native_backup_path(record)
    kernel = _kernel32()
    with ExitStack() as stack:
        directories = []
        for depth in range(len(root.parts), len(parent.parts) + 1):
            path = Path(*parent.parts[:depth])
            handle = stack.enter_context(_open_handle(kernel, path, directory=True))
            identity = _identity(kernel, handle)
            if (
                not identity.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
                or _final_path(kernel, handle).parts != path.parts
            ):
                raise PermissionError("replacement directory handle mismatch")
            directories.append((path, handle, identity.volume, identity.index))

        def verify_directories() -> None:
            for path, handle, volume, index in directories:
                identity = _identity(kernel, handle)
                if (
                    (identity.volume, identity.index) != (volume, index)
                    or _final_path(kernel, handle).parts != path.parts
                ):
                    raise PermissionError("replacement directory changed")

        verify_directories()
        if _classify(original, record, root, check_original=True) != "original":
            raise PermissionError("original does not match planned identity and content")
        expected = ReplacementInspection("original", "original", "replacement", "missing")
        if inspect_replacement(record, root) != expected:
            raise PermissionError("replacement artifacts do not match prepared transaction")
        # Commit the intent before calling the OS; CAS prevents duplicate dispatch
        # from concurrent journal users of this transaction.
        journal.advance(transaction_id, "prepared", "replace_started")
        try:
            verify_directories()
            if _classify(original, record, root, check_original=True) != "original":
                raise PermissionError("original changed before replacement")
            if inspect_replacement(record, root) != expected:
                raise PermissionError("replacement artifacts changed before replacement")
            _replace_native(original, record.candidate, backup, record=record)
            verify_directories()
            observed = inspect_replacement(record, root)
            if observed != ReplacementInspection(
                "replacement", "original", "missing", "original",
            ):
                raise PermissionError(
                    "replacement result requires manual review: "
                    f"original={observed.original}, recovery={observed.recovery}, "
                    f"candidate={observed.candidate}, native_backup={observed.native_backup}; "
                    f"original_reason={_verification_reason(original, record, root)}"
                )
            journal.advance(transaction_id, "replace_started", "replaced")
            return observed
        except BaseException:
            # If the journal update itself fails, replace_started remains evidence
            # of an uncertain operation. Never attempt a second file mutation.
            journal.advance(transaction_id, "replace_started", "review_required")
            raise
