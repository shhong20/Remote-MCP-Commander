"""Non-destructive preparation of a Windows file replacement candidate."""
from __future__ import annotations

import hashlib
import re
import secrets
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_file_handles import (
    FileIdentity,
    _read_prefix,
    open_verified_file,
)
from remote_mcp_commander.agent.windows_new_upload import (
    CHUNK_BYTES,
    MAX_UPLOAD_BYTES,
    WindowsNewFileUpload,
)
from remote_mcp_commander.agent.windows_paths import parse_local_windows_path
from remote_mcp_commander.agent.windows_security_metadata import (
    require_default_stream_only,
    require_matching_security,
    security_descriptor_sddl,
)

MAX_REPLACEMENT_BYTES = MAX_UPLOAD_BYTES


@dataclass(frozen=True)
class ReplacementCandidate:
    original_path: str
    original_identity: FileIdentity
    original_sha256: str
    candidate_path: str
    candidate_sha256: str
    candidate_size: int


class WindowsReplacementPreparation:
    """Verify and pin the original, then stage a separately named candidate.

    This local prototype never overwrites or removes the original. The candidate
    is not an authorization to replace it later; publication needs a new guard.
    The configured directory must be protected from untrusted local changes.
    """

    def __init__(
        self, raw: str, root: Path, *, expected_sha256: str, size: int, sha256: str,
        transaction_id: str | None = None,
    ) -> None:
        if not 0 <= size <= MAX_REPLACEMENT_BYTES:
            raise ValueError("invalid replacement size")
        if not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in (expected_sha256, sha256)):
            raise ValueError("invalid replacement SHA-256")
        if transaction_id is not None and not re.fullmatch(r"[0-9a-f]{32}", transaction_id):
            raise ValueError("invalid replacement transaction ID")
        # Reject an invalid original path before creating any staging file.
        parse_local_windows_path(raw)
        self._stack = ExitStack()
        self.closed = False
        self.candidate: ReplacementCandidate | None = None
        self.expected_sha256 = expected_sha256
        self.sha256 = sha256
        self.size = size
        try:
            kernel, handle, original, identity, revalidate = self._stack.enter_context(
                open_verified_file(raw, root, allow_root_metadata_changes=True)
            )
            if identity.size > MAX_REPLACEMENT_BYTES:
                raise ValueError("original exceeds replacement size limit")
            require_default_stream_only(kernel, handle)
            self._original_security = security_descriptor_sddl(handle)
            self._original = original
            self._original_identity = identity
            self._revalidate = revalidate
            digest = hashlib.sha256()
            remaining = identity.size
            while remaining:
                data = _read_prefix(kernel, handle, min(remaining, CHUNK_BYTES))
                if not data:
                    raise OSError("original changed during replacement preparation")
                remaining -= len(data)
                digest.update(data)
            revalidate()
            if not secrets.compare_digest(digest.hexdigest(), expected_sha256):
                raise ValueError("original SHA-256 does not match expected SHA-256")
            self._candidate_path = original.parent / (
                ".remote-mcp-replacement-" + (transaction_id or secrets.token_hex(16))
                + ".candidate"
            )
            self._upload = self._stack.enter_context(
                WindowsNewFileUpload(
                    str(self._candidate_path), root, size=size, sha256=sha256,
                )
            )
            require_matching_security(self._original_security, self._upload._handle)
            revalidate()
        except BaseException:
            self.close()
            raise

    @property
    def received(self) -> int:
        return self._upload.received

    def write(self, offset: int, data: bytes) -> int:
        if self.closed:
            raise ValueError("replacement preparation is closed")
        self._revalidate()
        return self._upload.write(offset, data)

    def finish(self) -> ReplacementCandidate:
        if self.closed:
            raise ValueError("replacement preparation is closed")
        try:
            self._revalidate()
            require_matching_security(self._original_security, self._upload._handle)
            self._upload.finish()
            # No operation here can replace the original. If this final check
            # fails, the independently named candidate may remain for inspection.
            self._revalidate()
            self.candidate = ReplacementCandidate(
                original_path=str(self._original),
                original_identity=self._original_identity,
                original_sha256=self.expected_sha256,
                candidate_path=str(self._candidate_path),
                candidate_sha256=self.sha256,
                candidate_size=self.size,
            )
            return self.candidate
        finally:
            self.close()

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self._stack.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
