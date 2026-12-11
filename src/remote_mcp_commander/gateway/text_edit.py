"""Bounded exact edits of a verified snapshot, without filesystem mutation."""
from __future__ import annotations

import base64
import hashlib

from remote_mcp_commander.protocol import (
    ExactTextEditBody,
    FileReadResult,
    ReplacementPrepareSpec,
)

MAX_EDIT_BYTES = 262_144


def exact_edit_proposal(
    body: ExactTextEditBody, snapshot: FileReadResult,
) -> ReplacementPrepareSpec:
    if snapshot.rejected or not snapshot.eof or snapshot.offset != 0:
        raise ValueError("complete verified text snapshot required")
    original = snapshot.content
    raw = original.encode("utf-8")
    if (
        len(raw) > MAX_EDIT_BYTES or snapshot.size != len(raw)
        or snapshot.next_offset != len(raw)
    ):
        raise ValueError("complete bounded text snapshot required")
    if (
        snapshot.sha256 != body.expected_sha256
        or hashlib.sha256(raw).hexdigest() != body.expected_sha256
    ):
        raise ValueError("original SHA-256 mismatch")
    if any("\x00" in item for item in (original, body.old_text, body.new_text)):
        raise ValueError("binary text is not supported")
    count = original.count(body.old_text)
    if count != body.expected_replacements:
        raise ValueError("exact replacement count mismatch")
    size = len(raw) + count * (
        len(body.new_text.encode("utf-8")) - len(body.old_text.encode("utf-8"))
    )
    if not 0 <= size <= MAX_EDIT_BYTES:
        raise ValueError("edited file exceeds 256 KiB UTF-8 limit")
    data = original.replace(body.old_text, body.new_text).encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    if digest == body.expected_sha256:
        raise ValueError("replacement content is unchanged")
    return ReplacementPrepareSpec(
        path=body.path, expected_sha256=body.expected_sha256,
        sha256=digest, size=len(data), data_base64=base64.b64encode(data).decode("ascii"),
    )
