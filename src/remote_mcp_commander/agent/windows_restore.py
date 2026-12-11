"""Local-only restoration of a missing original, never an overwrite."""
from __future__ import annotations

import hashlib
import os
import secrets
from pathlib import Path

from remote_mcp_commander.agent.windows_file_handles import (
    _read_prefix,
    open_verified_file,
)
from remote_mcp_commander.agent.windows_new_upload import (
    CHUNK_BYTES,
    MAX_UPLOAD_BYTES,
    WindowsNewFileUpload,
)
from remote_mcp_commander.agent.windows_recovery_journal import RecoveryJournal
from remote_mcp_commander.agent.windows_replace_commit import (
    _ALLOWED_ATTRIBUTES,
    _classify,
    _require_root,
)
from remote_mcp_commander.agent.windows_security_metadata import (
    require_default_stream_only,
    require_matching_security,
    security_descriptor_sddl,
)


def restore_missing_original(
    journal: RecoveryJournal,
    transaction_id: str,
    configured_root: Path,
    *,
    exclusive_maintenance: bool = False,
) -> str:
    """Publish verified original bytes only if the original name is absent.

    Requires an externally protected local maintenance environment. It does
    not automatically reconcile uncertain journal states, overwrite an existing
    file, or restore every Windows metadata field. Recovery copies stay intact.
    """
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    if os.name != "nt":
        raise OSError("Windows restoration unavailable")
    record = journal.get(transaction_id)
    if record.state != "review_required":
        raise ValueError("transaction requires explicit review before restoration")
    root = _require_root(record, configured_root)
    original = Path(record.original)
    if _classify(original, record, root) != "missing":
        raise PermissionError("original must be missing; overwrite is forbidden")
    # Use only the pre-replacement recovery copy. Native partial-operation
    # backups are retained for inspection, not silently substituted.
    with open_verified_file(
        str(record.backup), root, allow_root_metadata_changes=True,
    ) as (kernel, handle, _, identity, revalidate):
        if identity.size > MAX_UPLOAD_BYTES or identity.attributes & ~_ALLOWED_ATTRIBUTES:
            raise PermissionError("unsupported recovery file size or attributes")
        require_default_stream_only(kernel, handle)
        security = security_descriptor_sddl(handle)
        if hashlib.sha256(security.encode()).hexdigest() != record.security_sha256:
            raise PermissionError("recovery security does not match journal")
        data = _read_prefix(kernel, handle, identity.size)
        revalidate()
        if len(data) != identity.size or not secrets.compare_digest(
            hashlib.sha256(data).hexdigest(), record.original_sha256,
        ):
            raise ValueError("recovery content does not match journal")
        if _classify(original, record, root) != "missing":
            raise PermissionError("original appeared before restoration")
        journal.advance(transaction_id, "review_required", "restore_started")
        try:
            with WindowsNewFileUpload(
                str(original), root, size=len(data), sha256=record.original_sha256,
            ) as upload:
                require_matching_security(security, upload._handle)
                for offset in range(0, len(data), CHUNK_BYTES):
                    upload.write(offset, data[offset:offset + CHUNK_BYTES])
                revalidate()
                if security_descriptor_sddl(handle) != security:
                    raise PermissionError("recovery security changed")
                require_default_stream_only(kernel, handle)
                require_matching_security(security, upload._handle)
                # The handle-based publish refuses any late target collision.
                upload.finish()
            revalidate()
            if _classify(original, record, root) != "original":
                raise PermissionError("restoration requires manual review")
            journal.advance(transaction_id, "restore_started", "restored")
            return str(original)
        except BaseException:
            journal.advance(transaction_id, "restore_started", "restore_review_required")
            raise
