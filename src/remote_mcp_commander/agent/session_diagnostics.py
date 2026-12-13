"""Read-only session diagnostics; never infer that a child is blocked on input."""
from remote_mcp_commander.protocol import (
    CommandSessionState,
    SessionInputState,
    SessionLifecyclePhase,
)


def session_diagnostics(
    state: CommandSessionState, *, input_enabled: bool, input_closed: bool = False,
    starting: bool = False, finishing: bool = False,
) -> tuple[SessionLifecyclePhase, SessionInputState]:
    if state != "running":
        return "finished", "closed"
    if finishing:
        return "finishing", "closed" if input_closed else "unavailable"
    if starting:
        return "starting", "unavailable"
    if not input_enabled:
        return "running", "disabled"
    return "running", "closed" if input_closed else "enabled"
