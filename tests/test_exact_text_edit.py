import base64
import hashlib

import pytest

from remote_mcp_commander.gateway.text_edit import exact_edit_proposal
from remote_mcp_commander.protocol import ExactTextEditBody, FileReadResult


def inputs(text="앞\r\nold\r\n끝", old="old", new="새 코드", count=1):
    raw = text.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    body = ExactTextEditBody(
        path=r"C:\Workspace\source.txt", expected_sha256=digest,
        old_text=old, new_text=new, expected_replacements=count,
    )
    snapshot = FileReadResult(
        request_id="read", path=body.path, content=text, size=len(raw),
        next_offset=len(raw), eof=True, sha256=digest,
    )
    return body, snapshot


def test_exact_edit_preserves_unicode_and_crlf():
    body, snapshot = inputs()
    result = exact_edit_proposal(body, snapshot)
    expected = "앞\r\n새 코드\r\n끝".encode()
    assert base64.b64decode(result.data_base64) == expected
    assert result.sha256 == hashlib.sha256(expected).hexdigest()
    assert result.size == len(expected)


def test_exact_edit_requires_explicit_match_count():
    body, snapshot = inputs("old old")
    with pytest.raises(ValueError, match="count"):
        exact_edit_proposal(body, snapshot)
    result = exact_edit_proposal(body.model_copy(update={"expected_replacements": 2}), snapshot)
    assert base64.b64decode(result.data_base64).decode() == "새 코드 새 코드"


@pytest.mark.parametrize("update", [
    {"rejected": True}, {"eof": False}, {"offset": 1},
    {"size": 999}, {"next_offset": 0}, {"sha256": "0" * 64},
    {"content": "tampered"},
])
def test_exact_edit_rejects_incomplete_or_stale_snapshot(update):
    body, snapshot = inputs()
    with pytest.raises(ValueError):
        exact_edit_proposal(body, snapshot.model_copy(update=update))


@pytest.mark.parametrize("text,old,new,count", [
    ("text", "missing", "new", 1),
    ("old", "old", "old", 1),
    ("old\x00", "old", "new", 1),
    ("old", "old", "\x00", 1),
    ("x" * 100, "x", "가" * 2000, 100),
    ("x" * 262145, "x", "y", 1),
])
def test_exact_edit_denies_invalid_or_oversize_edit(text, old, new, count):
    body, snapshot = inputs(text, old, new, count)
    with pytest.raises(ValueError):
        exact_edit_proposal(body, snapshot)


def test_exact_edit_can_prepare_empty_file():
    body, snapshot = inputs("old", "old", "")
    result = exact_edit_proposal(body, snapshot)
    assert result.size == 0 and result.data_base64 == ""
