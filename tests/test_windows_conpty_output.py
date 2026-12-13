import asyncio
from dataclasses import replace

import pytest

from remote_mcp_commander.agent.windows_conpty_async import ConPtySnapshot
from remote_mcp_commander.agent.windows_conpty_output import conpty_output, conpty_output_lines
from remote_mcp_commander.agent.windows_conpty_text import RetainedUtf8Output
from remote_mcp_commander.protocol import PtySessionLineOutputRequest, PtySessionOutputRequest

_ID = "a" * 32


@pytest.mark.parametrize("value", ["한글", "🙂", "A\x1b[31m한🙂\r\n"])
def test_incremental_utf8_never_rewrites_character_offsets(value: str) -> None:
    raw = value.encode("utf-8")
    decoder = RetainedUtf8Output(len(raw))
    previous = ""
    for length in range(len(raw) + 1):
        current = decoder.update(raw[:length])
        assert current.startswith(previous)
        assert "\ufffd" not in current
        previous = current
    assert decoder.update(raw, final=True) == value
    assert decoder.update(raw, final=True) == value


def test_invalid_and_truncated_utf8_finalization() -> None:
    decoder = RetainedUtf8Output(5)
    assert decoder.update(b"A\xff") == "A\ufffd"
    assert decoder.update(b"A\xff\xe3\x81") == "A\ufffd"
    assert decoder.update(b"A\xff\xe3\x81", final=True) == "A\ufffd\ufffd"
    with pytest.raises(ValueError):
        decoder.update(b"A\xff\xe3\x81\x82")
    with pytest.raises(ValueError):
        decoder.update(b"changed")


def test_output_protocol_preserves_character_offsets_and_closing_state() -> None:
    snapshot = ConPtySnapshot(state="closing", text="한🙂A", truncated=True)
    request = PtySessionOutputRequest(request_id="r", session_id=_ID, max_chars=1)
    first = conpty_output(request, snapshot)
    assert first.state == "running" and first.output == "한" and first.next_offset == 1
    second = conpty_output(request.model_copy(update={"offset": first.next_offset}), snapshot)
    assert second.output == "🙂" and second.next_offset == 2 and second.output_truncated
    bad = conpty_output(request.model_copy(update={"offset": 4}), snapshot)
    assert bad.rejected and bad.next_offset == 3
    final = conpty_output(
        request.model_copy(update={"offset": 3}), replace(snapshot, state="completed"),
    )
    assert final.state == "completed" and final.output == "" and not final.rejected
    assert final.eof and final.retained_chars == 3 and final.output_truncated


@pytest.mark.asyncio
async def test_line_protocol_waits_for_complete_line_and_then_final_partial() -> None:
    snapshot = ConPtySnapshot(state="running", text="한")
    request = PtySessionLineOutputRequest(request_id="r", session_id=_ID, wait_ms=1000)

    async def publish():
        nonlocal snapshot
        await asyncio.sleep(0.05)
        snapshot = replace(snapshot, text="한글\r\npartial")

    task = asyncio.create_task(publish())
    result = await conpty_output_lines(request, lambda: snapshot)
    await task
    assert result.content == "한글\r\n" and result.pending_partial and not result.eof
    assert result.next_line == 1 and not result.wait_timed_out
    closing = replace(snapshot, state="closing")
    immediate = request.model_copy(update={"offset": 1, "wait_ms": 0})
    result = await conpty_output_lines(immediate, lambda: closing)
    assert result.content == "" and not result.eof and result.pending_partial
    final = replace(snapshot, state="completed")
    result = await conpty_output_lines(immediate, lambda: final)
    assert result.content == "partial" and result.eof and not result.pending_partial


@pytest.mark.asyncio
async def test_line_protocol_timeout_truncation_and_tail() -> None:
    snapshot = ConPtySnapshot(state="running", text="one\npartial")
    request = PtySessionLineOutputRequest(
        request_id="r", session_id=_ID, offset=1, wait_ms=30,
    )
    result = await conpty_output_lines(request, lambda: snapshot)
    assert result.wait_timed_out and not result.eof and result.content == ""
    truncated = replace(snapshot, truncated=True)
    result = await conpty_output_lines(request, lambda: truncated)
    assert result.output_truncated and not result.wait_timed_out and not result.eof
    final = replace(truncated, state="failed", error="OSError")
    result = await conpty_output_lines(
        request.model_copy(update={"offset": -1}), lambda: final,
    )
    assert result.content == "partial" and result.eof and result.error == "OSError"
