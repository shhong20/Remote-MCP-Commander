"""Protected create-only transition intent journal; no runtime or service switch."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory

from remote_mcp_commander.agent.credential_store import create_private_directory
from remote_mcp_commander.native_candidate_audit import _inventory
from remote_mcp_commander.native_runtime_transition import _PATHS, plan_runtime_transition
from remote_mcp_commander.native_stage import _check_separation, _posix_copy, _windows_copy
from remote_mcp_commander.runtime_lock import RuntimeLockError

_DIGEST = re.compile(r"[a-f0-9]{64}")
_INTENT = "0001-intent.json"
_CANCEL = "0002-cancelled.json"
_CHECK = "0002-revalidated.json"


def _bytes(data: dict) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_digest(value: str) -> None:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ValueError("independently retained SHA-256 required")


def _write(directory: Path, name: str, payload: bytes) -> None:
    copy = _windows_copy if os.name == "nt" else _posix_copy
    with TemporaryDirectory(dir=directory) as scratch:
        source = Path(scratch) / name
        with source.open("xb") as stream:
            stream.write(payload)
        copy(source, directory / name, len(payload), _hash(payload))


def _intent(plan_sha256: str) -> bytes:
    _require_digest(plan_sha256)
    return _bytes({
        "schema_version": 1, "sequence": 1, "event": "intent",
        "plan_sha256": plan_sha256, "applied": False,
    })


def _terminal(plan_sha256: str, intent_sha256: str, event: str) -> bytes:
    return _bytes({
        "schema_version": 1, "sequence": 2, "event": event,
        "plan_sha256": plan_sha256, "previous_sha256": intent_sha256, "applied": False,
    })


def _check_file(records: dict, name: str, payload: bytes) -> None:
    record = records.get(name, {})
    if (
        record.get("kind") != "file" or record.get("size") != len(payload)
        or record.get("sha256") != _hash(payload)
    ):
        raise RuntimeLockError("transition journal record mismatch")


def _separate_journal(directory: Path, previous: dict, proposed: dict) -> None:
    sources = tuple(options[name] for options in (previous, proposed) for name in _PATHS)
    _check_separation(directory, (*sources, previous["credential"].parent,
                                  proposed["credential"].parent))


def inspect_transition_journal(
    *, directory: Path, expected_plan_sha256: str, expected_intent_sha256: str,
) -> dict:
    """Reconstruct known journal states from exact protected inventory bytes.

    Missing, partial, additional or modified records are rejected. A pending
    record is not proof of a live service switch. Do not delete, retry or
    recover an actual service automatically from this journal.
    """
    payload = _intent(expected_plan_sha256)
    _require_digest(expected_intent_sha256)
    if _hash(payload) != expected_intent_sha256:
        raise RuntimeLockError("independent intent digest mismatch")
    records = _inventory(directory)
    _check_file(records, _INTENT, payload)
    names = set(records)
    terminal = None
    if names == {".", _INTENT}:
        status = "pending_review"
    elif names == {".", _INTENT, _CANCEL}:
        status = "cancelled_without_switch"
        terminal = _terminal(expected_plan_sha256, expected_intent_sha256, "cancelled")
        _check_file(records, _CANCEL, terminal)
    elif names == {".", _INTENT, _CHECK}:
        status = "revalidated_without_switch"
        terminal = _terminal(expected_plan_sha256, expected_intent_sha256, "revalidated")
        _check_file(records, _CHECK, terminal)
    else:
        raise RuntimeLockError("unknown or incomplete transition journal")
    if records != _inventory(directory):
        raise RuntimeLockError("transition journal changed during inspection")
    return {
        "ok": True, "status": status, "plan_sha256": expected_plan_sha256,
        "intent_sha256": expected_intent_sha256,
        "terminal_sha256": _hash(terminal) if terminal is not None else None,
        "applied": False, "activated": False, "activation_ready": False,
        "requires_local_review": status == "pending_review",
    }


def prepare_transition_journal(
    *, directory: Path, previous: dict, proposed: dict, operation: str,
    expected_plan_sha256: str,
) -> dict:
    """Reverify the plan before writing a new protected intent record."""
    _require_digest(expected_plan_sha256)
    _separate_journal(directory, previous, proposed)
    plan = plan_runtime_transition(previous=previous, proposed=proposed, operation=operation)
    if not plan["ok"] or plan["applied"] or plan["plan_sha256"] != expected_plan_sha256:
        raise RuntimeLockError("transition plan differs from independent digest")
    payload = _intent(expected_plan_sha256)
    create_private_directory(directory)
    _write(directory, _INTENT, payload)
    return inspect_transition_journal(
        directory=directory, expected_plan_sha256=expected_plan_sha256,
        expected_intent_sha256=_hash(payload),
    )


def close_transition_journal(
    *, directory: Path, expected_plan_sha256: str, expected_intent_sha256: str,
    decision: str, previous: dict | None = None, proposed: dict | None = None,
    operation: str | None = None,
) -> dict:
    """Cancel or freshly revalidate an intent. No active pointer is written."""
    if decision not in {"cancel", "revalidate"}:
        raise ValueError("explicit journal disposition required")
    inspection = dict(
        directory=directory, expected_plan_sha256=expected_plan_sha256,
        expected_intent_sha256=expected_intent_sha256,
    )
    if inspect_transition_journal(**inspection)["status"] != "pending_review":
        raise RuntimeLockError("transition intent already closed")
    if decision == "revalidate":
        if previous is None or proposed is None or operation is None:
            raise ValueError("fresh transition inputs required")
        _separate_journal(directory, previous, proposed)
        plan = plan_runtime_transition(previous=previous, proposed=proposed, operation=operation)
        if not plan["ok"] or plan["applied"] or plan["plan_sha256"] != expected_plan_sha256:
            raise RuntimeLockError("transition plan changed")
        name, event = _CHECK, "revalidated"
    else:
        if any(item is not None for item in (previous, proposed, operation)):
            raise ValueError("cancel does not take transition inputs")
        name, event = _CANCEL, "cancelled"
    if inspect_transition_journal(**inspection)["status"] != "pending_review":
        raise RuntimeLockError("transition intent changed")
    _write(directory, name, _terminal(expected_plan_sha256, expected_intent_sha256, event))
    return inspect_transition_journal(**inspection)
