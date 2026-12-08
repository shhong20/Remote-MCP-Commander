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


def _domain_target(domain: LaunchdDomain, *, uid: int | None = None) -> str:
    if domain == "system":
        return "system"
    if domain not in {"user", "gui"}:
        raise ValueError("invalid launchd domain")
    if uid is None or type(uid) is not int or not 0 < uid <= 0xFFFFFFFF:
        raise ValueError("non-root local user required for launchd user domain")
    return f"{domain}/{uid}"


def _target(label: str, domain: LaunchdDomain, *, uid: int | None = None) -> str:
    validate_label(label)
    return f"{_domain_target(domain, uid=uid)}/{label}"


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
    target = _target(label, domain, uid=_local_uid())
    raw = _capture(["/bin/launchctl", "print", target], timeout)
    return _parse(raw, target, label, domain)


def _local_uid() -> int:
    if sys.platform != "darwin":
        raise LaunchdQueryError("launchd unavailable on this platform")
    uid = os.getuid()
    if uid != os.geteuid():
        raise LaunchdQueryError("launchd identity mismatch")
    return uid


@dataclass(frozen=True)
class LaunchdListEntry:
    label: str
    pid: int | None


@dataclass(frozen=True)
class LaunchdEnumeration:
    services: tuple[LaunchdListEntry, ...]
    truncated: bool
    unparsed: bool


_LIST_MAX_OUTPUT = 1024 * 1024
_ROW = re.compile(r"(?:\t{2}| {8})[ \t]*([0-9]{1,10}|-)[ \t]+"
                  r"(-|[+-]?[0-9]{1,10}|\(pe\))[ \t]+([^ \t]+)[ \t]*")


def _parse_services(raw: bytes, target: str, limit: int) -> LaunchdEnumeration:
    if len(raw) > _LIST_MAX_OUTPUT:
        raise LaunchdQueryError("launchd list unavailable")
    try:
        lines = raw.decode("utf-8", errors="strict").splitlines()
    except UnicodeError:
        raise LaunchdQueryError("launchd list unavailable") from None
    while lines and not lines[-1].strip():
        lines.pop()
    # launchctl may print the canonical domain identity instead of its alias.
    # Only the single first-level services block is interpreted.
    if len(lines) < 2 or not lines[0].endswith(" = {") or lines[-1] != "}":
        raise LaunchdQueryError("launchd list unavailable")
    header = lines[0][:-4]
    if header != target and not header.startswith("com.apple.xpc.launchd.domain."):
        raise LaunchdQueryError("launchd list unavailable")
    starts = [i for i, line in enumerate(lines) if line in ("\tservices = {", "    services = {")]
    if len(starts) != 1:
        raise LaunchdQueryError("launchd list unavailable")
    start = starts[0]
    closing = "\t}" if lines[start].startswith("\t") else "    }"
    entries: dict[str, LaunchdListEntry] = {}
    duplicate: set[str] = set()
    unparsed = False
    for line in lines[start + 1:-1]:
        if line == closing:
            break
        if not line.strip():
            continue
        match = _ROW.fullmatch(line)
        if match is None or _LABEL.fullmatch(match[3]) is None:
            unparsed = True
            continue
        label = match[3]
        pid = int(match[1]) if match[1] != "-" else 0
        if pid > 0x7FFFFFFF:
            unparsed = True
            continue
        if label in entries or label in duplicate:
            entries.pop(label, None)
            duplicate.add(label)
            unparsed = True
            continue
        entries[label] = LaunchdListEntry(label, pid or None)
    else:
        raise LaunchdQueryError("launchd list unavailable")
    ordered = sorted(entries.values(), key=lambda item: item.label)
    return LaunchdEnumeration(tuple(ordered[:limit]), len(ordered) > limit, unparsed)


def enumerate_services(
    domain: LaunchdDomain = "system", *, limit: int = 100, timeout: float = 5,
) -> LaunchdEnumeration:
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("invalid launchd list limit")
    if not math.isfinite(timeout) or not 0.1 <= timeout <= 15:
        raise ValueError("invalid launchd query timeout")
    target = _domain_target(domain, uid=_local_uid())
    raw = _capture(["/bin/launchctl", "print", target], timeout, limit=_LIST_MAX_OUTPUT)
    return _parse_services(raw, target, limit)


@dataclass(frozen=True)
class LaunchdConfiguration:
    label: str
    domain: LaunchdDomain
    service_type: str
    run_at_load: bool | None
    keep_alive: bool | None
    binary_configured: bool | None
    arguments_configured: bool | None


_CONFIG_TYPES = {
    "LaunchDaemon": "launch_daemon",
    "LaunchAgent": "launch_agent",
    "Submitted": "submitted",
}
_PROPERTY_TOKEN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9 _-]{0,79}")


def _parse_configuration(
    raw: bytes, target: str, label: str, domain: LaunchdDomain,
) -> LaunchdConfiguration:
    """Project recognized runtime indicators, not the original plist settings."""
    if len(raw) > _MAX_OUTPUT:
        raise LaunchdQueryError("launchd configuration unavailable")
    try:
        lines = raw.decode("utf-8", errors="strict").splitlines()
    except UnicodeError:
        raise LaunchdQueryError("launchd configuration unavailable") from None
    while lines and not lines[-1].strip():
        lines.pop()
    if len(lines) < 2 or lines[0] != f"{target} = {{" or lines[-1] != "}":
        raise LaunchdQueryError("launchd configuration unavailable")

    fields: dict[str, list[str]] = {
        "type": [], "properties": [], "program": [], "arguments": [],
    }
    # Do not read a path or plist from launchctl output. Only accept direct
    # diagnostic fields; values containing paths/arguments stay local.
    for line in lines[1:-1]:
        match = re.fullmatch(
            r"(?:\t| {4})(type|properties|program|arguments) = (.*)", line,
        )
        if match is not None:
            fields[match[1]].append(match[2])

    service_type = "unknown"
    if len(fields["type"]) == 1:
        service_type = _CONFIG_TYPES.get(fields["type"][0], "unknown")
    flags: set[str] = set()
    if len(fields["properties"]) == 1:
        tokens = [part.strip() for part in fields["properties"][0].split("|")]
        if tokens and all(_PROPERTY_TOKEN.fullmatch(part) for part in tokens):
            flags = set(tokens)

    binary = None
    if len(fields["program"]) == 1 and fields["program"][0].strip():
        binary = True
    elif not fields["program"] and "inferred program" in flags:
        binary = True
    arguments = True if fields["arguments"] == ["{"] else None
    return LaunchdConfiguration(
        label=label, domain=domain, service_type=service_type,
        run_at_load=True if "runatload" in flags else None,
        keep_alive=True if "keepalive" in flags else None,
        binary_configured=binary, arguments_configured=arguments,
    )


def query_service_configuration(
    label: str, domain: LaunchdDomain = "system", *, timeout: float = 5,
) -> LaunchdConfiguration:
    validate_label(label)
    if not math.isfinite(timeout) or not 0.1 <= timeout <= 15:
        raise ValueError("invalid launchd query timeout")
    target = _target(label, domain, uid=_local_uid())
    raw = _capture(["/bin/launchctl", "print", target], timeout)
    return _parse_configuration(raw, target, label, domain)
