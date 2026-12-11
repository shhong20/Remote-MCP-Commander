"""Non-destructive verified recovery copy and read-only recovery inspection."""
from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_file_handles import (
    _read_prefix,
    open_verified_file,
    read_verified_download_snapshot,
)
from remote_mcp_commander.agent.windows_new_upload import (
    CHUNK_BYTES,
    MAX_UPLOAD_BYTES,
    WindowsNewFileUpload,
)
from remote_mcp_commander.agent.windows_security_metadata import (
    require_default_stream_only,
    require_matching_security,
    security_descriptor_sddl,
)


@dataclass(frozen=True)
class RecoveryCopy:
    original_path: str
    backup_path: str
    original_sha256: str
    size: int
    security_sha256: str


def create_verified_recovery_copy(
    raw: str, root: Path, *, expected_sha256: str, transaction_id: str | None = None,
) -> RecoveryCopy:
    """Create a separate data backup only when inherited security matches exactly.

    No replacement is performed. No SACL, EFS or full metadata recovery claim.
    A protected operator-controlled workspace is mandatory.
    """
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("invalid recovery SHA-256")
    if transaction_id is not None and not re.fullmatch(r"[0-9a-f]{32}", transaction_id):
        raise ValueError("invalid recovery transaction ID")
    with open_verified_file(
        raw, root, allow_root_metadata_changes=True,
    ) as (kernel, handle, path, identity, revalidate):
        if identity.size > MAX_UPLOAD_BYTES:
            raise ValueError("original exceeds recovery limit")
        # Reject read-only, system, sparse, compressed, offline and encrypted files.
        if identity.attributes & 0x00005A05:
            raise PermissionError("special Windows file attributes are unsupported")
        require_default_stream_only(kernel, handle)
        original_security = security_descriptor_sddl(handle)
        data = _read_prefix(kernel, handle, identity.size)
        revalidate()
        if len(data) != identity.size or hashlib.sha256(data).hexdigest() != expected_sha256:
            raise ValueError("original SHA-256 does not match expected SHA-256")
        identifier = transaction_id or secrets.token_hex(16)
        backup = path.parent / (".remote-mcp-recovery-" + identifier + ".backup")
        with WindowsNewFileUpload(
            str(backup), root, size=len(data), sha256=expected_sha256,
        ) as upload:
            # Check ACL before transferring any original content.
            require_matching_security(original_security, upload._handle)
            for offset in range(0, len(data), CHUNK_BYTES):
                upload.write(offset, data[offset:offset + CHUNK_BYTES])
            revalidate()
            if security_descriptor_sddl(handle) != original_security:
                raise PermissionError("original security changed")
            require_matching_security(original_security, upload._handle)
            upload.finish()
        revalidate()
        return RecoveryCopy(
            str(path), str(backup), expected_sha256, len(data),
            hashlib.sha256(original_security.encode()).hexdigest(),
        )


def inspect_recovery_copy(copy: RecoveryCopy, root: Path) -> str:
    """Return verified/missing/changed/unavailable without deleting or restoring."""
    try:
        with open_verified_file(
            copy.backup_path, root,
        ) as (kernel, handle, _, identity, revalidate):
            if identity.size != copy.size or identity.size > MAX_UPLOAD_BYTES:
                return "changed"
            require_default_stream_only(kernel, handle)
            security = hashlib.sha256(security_descriptor_sddl(handle).encode()).hexdigest()
            data = _read_prefix(kernel, handle, identity.size)
            revalidate()
            if (
                len(data) != copy.size
                or hashlib.sha256(data).hexdigest() != copy.original_sha256
                or security != copy.security_sha256
            ):
                return "changed"
            return "verified"
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError, RuntimeError):
        return "unavailable"


def inspect_original(copy: RecoveryCopy, root: Path) -> str:
    """Inspect original data; never infer permission to overwrite from the result."""
    try:
        original = read_verified_download_snapshot(
            copy.original_path, root, max_file_bytes=MAX_UPLOAD_BYTES,
        )
        return "unchanged" if original.sha256 == copy.original_sha256 else "changed"
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError, RuntimeError):
        return "unavailable"
