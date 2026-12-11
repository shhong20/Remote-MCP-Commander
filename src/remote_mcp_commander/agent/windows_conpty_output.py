"""Local read-only projection into the existing PTY output protocol."""
from __future__ import annotations

import asyncio
from collections.abc import Callable

from remote_mcp_commander.agent.output_lines import paginate_lines
from remote_mcp_commander.agent.windows_conpty_async import ConPtySnapshot
from remote_mcp_commander.protocol import (
    CommandSessionState,
    PtySessionLineOutput,
    PtySessionLineOutputRequest,
    PtySessionOutput,
    PtySessionOutputRequest,
)

_POLL_SECONDS = 0.02


def protocol_state(snapshot: ConPtySnapshot) -> CommandSessionState:
    if snapshot.state in {"starting", "running", "closing"}:
        # Legacy protocol has no starting/closing state. Keep these live until
        # native teardown is finished; never report premature completion.
        return "running"
    if snapshot.state == "completed":
        return "completed"
    if snapshot.state == "cancelled":
        return "cancelled"
    if snapshot.state == "timed_out":
        return "timed_out"
    return "failed"


def conpty_output(
    request: PtySessionOutputRequest, snapshot: ConPtySnapshot,
) -> PtySessionOutput:
    fields = dict(
        request_id=request.request_id, session_id=request.session_id,
        state=protocol_state(snapshot), output_truncated=snapshot.truncated,
        retained_chars=len(snapshot.text),
    )
    if request.offset > len(snapshot.text):
        return PtySessionOutput(
            **fields, next_offset=len(snapshot.text), rejected=True,
            error="PTY output offset exceeds retained output",
        )
    text = snapshot.text[request.offset:request.offset + request.max_chars]
    return PtySessionOutput(
        **fields, output=text, next_offset=request.offset + len(text),
        eof=(
            protocol_state(snapshot) != "running"
            and request.offset + len(text) >= len(snapshot.text)
        ),
        error=snapshot.error,
    )


async def conpty_output_lines(
    request: PtySessionLineOutputRequest, get_snapshot: Callable[[], ConPtySnapshot],
) -> PtySessionLineOutput:
    """Poll coherent snapshots without binding a native worker to a caller event loop."""
    loop = asyncio.get_running_loop()
    started = loop.time()
    deadline = started + request.wait_ms / 1000
    timed_out = False
    while True:
        snapshot = get_snapshot()
        state = protocol_state(snapshot)
        running = state == "running"
        page = paginate_lines(
            snapshot.text, running=running, offset=request.offset, max_lines=request.max_lines,
        )
        if (
            not request.wait_ms or request.offset < 0 or page.content
            or not running or snapshot.truncated
        ):
            break
        remaining = deadline - loop.time()
        if remaining <= 0:
            timed_out = True
            break
        await asyncio.sleep(min(_POLL_SECONDS, remaining))
    waited_ms = max(0, int((loop.time() - started) * 1000)) if request.wait_ms else 0
    return PtySessionLineOutput(
        request_id=request.request_id, session_id=request.session_id, state=state,
        content=page.content, total_lines=page.total_lines, start_line=page.start_line,
        next_line=page.next_line, eof=page.eof, pending_partial=page.pending_partial,
        output_truncated=snapshot.truncated, waited_ms=waited_ms,
        wait_timed_out=timed_out, error=snapshot.error,
    )
