"""Restricted launchd control primitive; not yet exposed to remote callers."""
from __future__ import annotations

import math
import time
from collections.abc import Collection
from dataclasses import dataclass
from threading import Lock
from typing import Literal

from . import macos_launchd as launchd

_LOCK = Lock()
Action = Literal["start", "restart"]
ControlDomain = Literal["user", "gui"]


class ControlRejected(ValueError):
    """Pre-dispatch policy or observation mismatch."""


@dataclass(frozen=True)
class ControlResult:
    action: Action
    initial_state: str
    initial_pid: int | None
    final_state: str
    final_pid: int | None
    outcome: Literal["completed", "uncertain"]
    dispatched: bool


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining < 0.1:
        raise TimeoutError
    return min(remaining, 15.0)


def _observe(target, label, domain, deadline):
    raw = launchd._capture(["/bin/launchctl", "print", target], _remaining(deadline))
    return (
        launchd._parse(raw, target, label, domain),
        launchd._parse_configuration(raw, target, label, domain),
    )


def control_service(
    label: str, domain: ControlDomain, action: Action, *,
    expected_state: str, expected_pid: int | None = None,
    approved: bool = False, allowed_services: Collection[tuple[str, str]] = (),
    timeout: float = 10, deadline: float | None = None,
) -> ControlResult:
    """Trusted local entry; approved is not an external approval credential."""
    launchd.validate_label(label)
    if (
        approved is not True or domain not in {"user", "gui"}
        or label.lower().startswith("com.apple.")
        or (domain, label) not in allowed_services
    ):
        raise ControlRejected("launchd control not authorized")
    if action == "start":
        if expected_state not in {"not_running", "waiting"} or expected_pid is not None:
            raise ControlRejected("start requires a non-running observation")
    elif action == "restart":
        if (
            expected_state != "running" or type(expected_pid) is not int
            or not 2 <= expected_pid <= 0x7FFFFFFF
        ):
            raise ControlRejected("restart requires running state and observed PID")
    else:
        raise ControlRejected("unsupported launchd action")
    if not math.isfinite(timeout) or not 0.1 <= timeout <= 15:
        raise ControlRejected("invalid launchd control timeout")
    if deadline is not None and not math.isfinite(deadline):
        raise ControlRejected("invalid launchd control deadline")
    end = time.monotonic() + timeout
    if deadline is not None:
        end = min(end, deadline)
    uid = launchd._local_uid()
    if uid <= 0:
        raise ControlRejected("root service control is not supported")
    target = launchd._target(label, domain, uid=uid)
    if not _LOCK.acquire(blocking=False):
        raise ControlRejected("launchd control already active")
    try:
        try:
            initial, configuration = _observe(target, label, domain, end)
            if (
                initial.state != expected_state or initial.pid != expected_pid
                or configuration.service_type != "launch_agent"
                or configuration.binary_configured is not True
            ):
                raise ControlRejected("launchd precondition failed")
            # A label/PID observation is not an atomic compare-and-swap with
            # launchd. Operator-protected service definitions remain required.
            remaining = _remaining(end)
        except (TimeoutError, launchd.LaunchdQueryError, OSError):
            raise ControlRejected("launchd preflight unavailable") from None

        argv = ["/bin/launchctl", "kickstart"]
        if action == "restart":
            argv.append("-k")
        argv.append(target)
        final_state = "unknown"
        final_pid = None
        try:
            launchd._capture(argv, remaining, limit=4096)
            while time.monotonic() < end:
                final, _ = _observe(target, label, domain, end)
                final_state, final_pid = final.state, final.pid
                if (
                    final_state == "running" and final_pid is not None
                    and (action == "start" or final_pid != expected_pid)
                ):
                    return ControlResult(
                        action, initial.state, initial.pid, final_state, final_pid,
                        "completed", True,
                    )
                time.sleep(min(0.1, max(0.0, end - time.monotonic())))
        except (TimeoutError, launchd.LaunchdQueryError, OSError, ValueError):
            final_state, final_pid = "unknown", None
        # A native request might have taken effect even when its client failed.
        # Never retry or compensate by killing or unloading the service.
        return ControlResult(
            action, initial.state, initial.pid, final_state, final_pid,
            "uncertain", True,
        )
    finally:
        _LOCK.release()
