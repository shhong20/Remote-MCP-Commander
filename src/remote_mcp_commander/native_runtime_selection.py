"""Atomic create-only selection marker for a reviewed transition, not a live switch."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from remote_mcp_commander.agent.credential_store import create_private_directory, create_token
from remote_mcp_commander.native_candidate import _venv_layout
from remote_mcp_commander.native_candidate_audit import _inventory
from remote_mcp_commander.native_runtime_transition import _PATHS, plan_runtime_transition
from remote_mcp_commander.native_stage import _check_separation
from remote_mcp_commander.native_transition_journal import (
    _require_digest,
    inspect_transition_journal,
)
from remote_mcp_commander.runtime_lock import RuntimeLockError

_INTENT = "selection-intent"
_COMMIT = "selection-committed"


def _marker(plan: str, previous: str, proposed: str, event: str) -> str:
    for value in (plan, previous, proposed):
        _require_digest(value)
    if previous == proposed:
        raise ValueError("distinct runtime inventories required")
    return hashlib.sha256(json.dumps({
        "schema_version": 1, "event": event, "plan": plan,
        "previous": previous, "proposed": proposed,
    }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _check(records, name, marker):
    payload = (marker + "\n").encode("ascii")
    record = records.get(name, {})
    if (
        record.get("kind") != "file" or record.get("size") != len(payload)
        or record.get("sha256") != hashlib.sha256(payload).hexdigest()
    ):
        raise RuntimeLockError("selection marker mismatch")


def inspect_selection(
    *, directory: Path, expected_plan_sha256: str, previous_inventory_sha256: str,
    proposed_inventory_sha256: str, expected_selection_sha256: str,
) -> dict:
    """Read only an isolated selection record, never discover a live runtime."""
    args = (expected_plan_sha256, previous_inventory_sha256, proposed_inventory_sha256)
    intent = _marker(*args, "intent")
    _require_digest(expected_selection_sha256)
    if intent != expected_selection_sha256:
        raise RuntimeLockError("independent selection digest mismatch")
    records = _inventory(directory)
    _check(records, _INTENT, intent)
    if set(records) == {".", _INTENT}:
        committed = False
    elif set(records) == {".", _INTENT, _COMMIT}:
        _check(records, _COMMIT, _marker(*args, "commit"))
        committed = True
    else:
        raise RuntimeLockError("selection contains incomplete or unexpected objects")
    if records != _inventory(directory):
        raise RuntimeLockError("selection changed during inspection")
    return {
        "ok": True, "status": "selection_committed" if committed else "selection_pending",
        "selection_sha256": intent, "committed": committed,
        "selected_inventory_sha256": (
            proposed_inventory_sha256 if committed else previous_inventory_sha256
        ),
        "applied": False, "activated": False, "activation_ready": False,
    }


def _qualify(directory, journal_directory, expected_intent_sha256,
             expected_terminal_sha256, previous, proposed, operation, expected_plan_sha256):
    _require_digest(expected_terminal_sha256)
    _check_separation(directory, (
        journal_directory, previous["credential"].parent, proposed["credential"].parent,
        *(options[name] for options in (previous, proposed) for name in _PATHS),
    ))
    plan = plan_runtime_transition(previous=previous, proposed=proposed, operation=operation)
    if not plan["ok"] or plan["applied"] or plan["plan_sha256"] != expected_plan_sha256:
        raise RuntimeLockError("selection plan rejected")
    journal = inspect_transition_journal(
        directory=journal_directory, expected_plan_sha256=expected_plan_sha256,
        expected_intent_sha256=expected_intent_sha256,
    )
    if (
        journal["status"] != "revalidated_without_switch"
        or journal["terminal_sha256"] != expected_terminal_sha256
    ):
        raise RuntimeLockError("freshly revalidated transition journal required")
    return (
        expected_plan_sha256, plan["previous_inventory_sha256"], plan["proposed_inventory_sha256"],
    )


def _inspection(directory, args, digest):
    return dict(
        directory=directory, expected_plan_sha256=args[0], previous_inventory_sha256=args[1],
        proposed_inventory_sha256=args[2], expected_selection_sha256=digest,
    )


def prepare_selection(*, directory: Path, **kwargs) -> dict:
    """Publish the initial selection marker, leaving the prior inventory selected."""
    args = _qualify(directory, **kwargs)
    marker = _marker(*args, "intent")
    create_private_directory(directory)
    create_token(directory / _INTENT, marker)
    return inspect_selection(**_inspection(directory, args, marker))


def commit_selection(*, directory: Path, expected_selection_sha256: str, **kwargs) -> dict:
    """Reverify both candidates, then atomically publish a single commit marker.

    Reusing the native no-replace publication primitive prevents overwriting
    the prior record. Failure before publication leaves the previous choice;
    failure after publication requires read-only reconciliation. No service,
    process, runtime directory or global active pointer is changed.
    """
    args = _qualify(directory, **kwargs)
    inspection = _inspection(directory, args, expected_selection_sha256)
    if inspect_selection(**inspection)["committed"]:
        raise RuntimeLockError("selection already committed")
    create_token(directory / _COMMIT, _marker(*args, "commit"))
    return inspect_selection(**inspection)


def resolve_reviewed_selection(
    *, directory: Path, expected_selection_sha256: str, **kwargs,
) -> dict:
    """Resolve only a freshly verified per-transition selection, without execution.

    Both signed candidates and the closed journal must still match their
    independent digests. A returned path is descriptive, not permission to
    execute: the base Python distribution and service ownership remain outside
    this verification boundary.
    """
    args = _qualify(directory, **kwargs)
    inspection = _inspection(directory, args, expected_selection_sha256)
    selected = inspect_selection(**inspection)
    options = kwargs["proposed"] if selected["committed"] else kwargs["previous"]
    if selected["selected_inventory_sha256"] != options["expected_inventory_sha256"]:
        raise RuntimeLockError("selection inventory differs from candidate")
    candidate = options["destination"]
    launcher, _ = _venv_layout(candidate / "venv")
    if launcher.resolve(strict=True).parts != launcher.parts or not launcher.is_file():
        raise RuntimeLockError("selected launcher path rejected")
    if inspect_selection(**inspection) != selected:
        raise RuntimeLockError("selection changed during resolution")
    return {
        **selected, "status": "reviewed_selection_resolved",
        "candidate_directory": str(candidate), "launcher_path": str(launcher),
        "configuration_path": str(options["credential"].parent / "agent.json"),
        "execution_authorized": False, "interpreter_provenance": False,
    }
