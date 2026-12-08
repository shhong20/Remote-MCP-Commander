"""Bounded read-only launchd inspection via the native macOS launchctl.

The print output is diagnostic text, not a stable API. Never return it or
interpret unknown layouts as a confirmed stopped/running state.
"""
from __future__ import annotations

import math
import os
import re
import selectors
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Literal

LaunchdDomain = Literal["system", "user", "gui"]
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,255}")
_MAX_OUTPUT = 256 * 1024
_STATES = {
    "running": "running",
    "not running": "not_running",
    "waiting": "waiting",
    "spawn scheduled": "spawn_scheduled",
    "starting": "starting",
    "stopping": "stopping",
    "exited": "exited",
}


class LaunchdQueryError(RuntimeError):
    """Sanitized inspection failure; never contains native command output."""


@dataclass(frozen=True)
class LaunchdObservation:
    label: str
    domain: LaunchdDomain
    state: str
    pid: int | None


def validate_label(label: str) -> None:
    if not isinstance(label, str) or _LABEL.fullmatch(label) is None:
        raise ValueError("invalid launchd service label")


def _target(label: str, domain: LaunchdDomain, *, uid: int | None = None) -> str:
    validate_label(label)
    if domain == "system":
        return f"system/{label}"
    if domain not in {"user", "gui"}:
        raise ValueError("invalid launchd domain")
    if uid is None or type(uid) is not int or not 0 < uid <= 0xFFFFFFFF:
        raise ValueError("non-root local user required for launchd user domain")
    return f"{domain}/{uid}/{label}"


def _parse(raw: bytes, target: str, label: str, domain: LaunchdDomain) -> LaunchdObservation:
    unknown = LaunchdObservation(label, domain, "unknown", None)
    if len(raw) > _MAX_OUTPUT:
        return unknown
    try:
        lines = raw.decode("utf-8", errors="strict").splitlines()
    except UnicodeError:
        return unknown
    # Only accept the exact service target and direct fields at the first
    # indentation level. Nested arguments/environment are never returned.
    while lines and not lines[-1].strip():
        lines.pop()
    if len(lines) < 2 or lines[0] != f"{target} = {{" or lines[-1] != "}":
        return unknown
    state_fields = []
    pid_fields = []
    for line in lines[1:-1]:
        if match := re.fullmatch(r"(?:\t| {4})state = ([a-z ]{1,40})", line):
            state_fields.append(match[1])
        elif match := re.fullmatch(r"(?:\t| {4})pid = ([0-9]{1,10})", line):
            pid_fields.append(int(match[1]))
        elif re.match(r"(?:\t| {4})(?:state|pid) =", line):
            return unknown
    if len(state_fields) != 1 or len(pid_fields) > 1:
        return unknown
    state = _STATES.get(state_fields[0], "unknown")
    if state != "running":
        return LaunchdObservation(label, domain, state, None)
    if len(pid_fields) != 1 or not 0 < pid_fields[0] <= 0x7FFFFFFF:
        return unknown
    return LaunchdObservation(label, domain, state, pid_fields[0])


def _capture(argv: list[str], timeout: float, *, limit: int = _MAX_OUTPUT) -> bytes:
    """POSIX-only bounded pipe reader, no inherited environment or shell."""
    deadline = time.monotonic() + timeout
    try:
        with subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, cwd="/", close_fds=True,
            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"},
        ) as process:
            try:
                assert process.stdout is not None
                output = bytearray()
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            raise LaunchdQueryError("launchd query timed out")
                        chunk = os.read(process.stdout.fileno(), min(8192, limit + 1 - len(output)))
                        if not chunk:
                            break
                        output.extend(chunk)
                        if len(output) > limit:
                            raise LaunchdQueryError("launchd output exceeds limit")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise LaunchdQueryError("launchd query timed out")
                if process.wait(timeout=remaining) != 0:
                    raise LaunchdQueryError("launchd query unavailable")
                return bytes(output)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
    except subprocess.TimeoutExpired:
        raise LaunchdQueryError("launchd query timed out") from None
    except OSError:
        raise LaunchdQueryError("launchd query unavailable") from None


def query_service(
    label: str, domain: LaunchdDomain = "system", *, timeout: float = 5,
) -> LaunchdObservation:
    validate_label(label)
    if not math.isfinite(timeout) or not 0.1 <= timeout <= 15:
        raise ValueError("invalid launchd query timeout")
    if sys.platform != "darwin":
        raise LaunchdQueryError("launchd unavailable on this platform")
    # No caller-supplied UID or arbitrary domain/command. Refuse a root
    # user-domain lookup rather than implicitly selecting another login.
    uid = os.getuid()
    if uid != os.geteuid():
        raise LaunchdQueryError("launchd identity mismatch")
    target = _target(label, domain, uid=uid)
    raw = _capture(["/bin/launchctl", "print", target], timeout)
    return _parse(raw, target, label, domain)
