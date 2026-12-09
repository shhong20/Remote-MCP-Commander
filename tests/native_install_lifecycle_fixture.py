"""Shared fixture-only signed install review and disabled service staging checks."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

from remote_mcp_commander.agent.credential_store import create_private_directory, create_token
from remote_mcp_commander.native_candidate import _venv_layout, install_runtime_candidate
from remote_mcp_commander.native_candidate_audit import audit_candidate
from remote_mcp_commander.native_install_review import prepare_installation_review
from remote_mcp_commander.native_runtime_selection import commit_selection, prepare_selection
from remote_mcp_commander.native_runtime_transition import plan_runtime_transition
from remote_mcp_commander.native_service_stage import (
    prepare_service_definition,
    verify_service_definition,
)
from remote_mcp_commander.native_transition_journal import (
    close_transition_journal,
    inspect_transition_journal,
    prepare_transition_journal,
)
from remote_mcp_commander.runtime_lock import RuntimeLockError


def exercise_review_and_service(root, options, inventory, write_config):
    config = root / "launch-config"
    create_private_directory(config)
    agent_id = "fixture-review"
    gateway_ws = "wss://fixture.invalid/ws/agent/fixture-review"
    write_config(config / "agent.json", json.dumps({
        "schema_version": 1, "agent_id": agent_id, "gateway_ws": gateway_ws,
    }).encode())
    credential = config / "agent-token"
    create_token(credential, "fixture-only-credential")
    launcher, _ = _venv_layout(options["destination"] / "venv")
    # Inert locally built test artifacts only: these hashes are not vendor
    # attestations and this helper is not a production trust procedure.
    kwargs = dict(
        **options, state_directory=root / "review-evidence",
        expected_inventory_sha256=inventory["inventory_sha256"],
        credential=credential, agent_id=agent_id, gateway_ws=gateway_ws,
        expected_base_sha256=hashlib.sha256(
            Path(sys._base_executable).resolve().read_bytes(),
        ).hexdigest(),
        expected_launcher_sha256=hashlib.sha256(launcher.read_bytes()).hexdigest(),
    )
    review = prepare_installation_review(**kwargs)
    assert review["ok"] and not review["activation_ready"]
    service = root / "service-evidence"
    staged = prepare_service_definition(
        **kwargs, service_directory=service, expected_review_sha256=review["review_sha256"],
    )
    assert staged["ok"] and not staged["registered"] and not staged["activated"]
    verified = verify_service_definition(
        **kwargs, service_directory=service, expected_review_sha256=review["review_sha256"],
    )
    assert verified["definition_sha256"] == staged["definition_sha256"]
    with pytest.raises(RuntimeLockError, match="independent review digest"):
        verify_service_definition(
            **kwargs, service_directory=service, expected_review_sha256="0" * 64,
        )


def exercise_two_version_transition(root, old_inputs, new_inputs, write_config):
    config = root / "transition-config"
    create_private_directory(config)
    agent_id = "fixture-transition"
    gateway_ws = "wss://fixture.invalid/ws/agent/fixture-transition"
    write_config(config / "agent.json", json.dumps({
        "schema_version": 1, "agent_id": agent_id, "gateway_ws": gateway_ws,
    }).encode())
    credential = config / "agent-token"
    create_token(credential, "fixture-only-credential")

    def install_review(inputs, label):
        options = dict(destination=root / (label + "-candidate"), **inputs)
        assert install_runtime_candidate(**options)["ok"]
        inventory = audit_candidate(**options)
        launcher, _ = _venv_layout(options["destination"] / "venv")
        kwargs = dict(
            **options, state_directory=root / (label + "-review"),
            expected_inventory_sha256=inventory["inventory_sha256"],
            credential=credential, agent_id=agent_id, gateway_ws=gateway_ws,
            expected_base_sha256=hashlib.sha256(
                Path(sys._base_executable).resolve().read_bytes(),
            ).hexdigest(),
            expected_launcher_sha256=hashlib.sha256(launcher.read_bytes()).hexdigest(),
        )
        review = prepare_installation_review(**kwargs)
        full = dict(
            **kwargs, service_directory=root / (label + "-service"),
            expected_review_sha256=review["review_sha256"],
        )
        assert prepare_service_definition(**full)["ok"]
        return full

    previous = install_review(old_inputs, "old")
    proposed = install_review(new_inputs, "new")
    update = dict(previous=previous, proposed=proposed, operation="update")
    plan = plan_runtime_transition(**update)
    assert plan["previous_version"] == "1.2.3" and plan["proposed_version"] == "1.2.4"
    assert not plan["applied"] and not plan["activation_ready"]
    rollback = plan_runtime_transition(previous=proposed, proposed=previous, operation="rollback")
    assert rollback["plan_sha256"] != plan["plan_sha256"]
    journal = prepare_transition_journal(
        directory=root / "transition-journal", **update,
        expected_plan_sha256=plan["plan_sha256"],
    )
    inspection = dict(
        directory=root / "transition-journal", expected_plan_sha256=plan["plan_sha256"],
        expected_intent_sha256=journal["intent_sha256"],
    )
    assert inspect_transition_journal(**inspection)["status"] == "pending_review"
    closed = close_transition_journal(**inspection, decision="revalidate", **update)
    assert closed["status"] == "revalidated_without_switch"
    assert not closed["applied"] and not closed["activated"]
    selection_args = dict(
        directory=root / "transition-selection", journal_directory=root / "transition-journal",
        expected_intent_sha256=journal["intent_sha256"],
        expected_terminal_sha256=closed["terminal_sha256"],
        expected_plan_sha256=plan["plan_sha256"], **update,
    )
    pending = prepare_selection(**selection_args)
    assert pending["selected_inventory_sha256"] == previous["expected_inventory_sha256"]
    committed = commit_selection(**selection_args, expected_selection_sha256=(
        pending["selection_sha256"]
    ))
    assert committed["selected_inventory_sha256"] == proposed["expected_inventory_sha256"]
    assert not committed["activated"] and not committed["applied"]
    # Tamper only the disposable proposed candidate. The previous version
    # must remain independently verifiable; the update must fail closed.
    (proposed["destination"] / "unexpected").write_bytes(b"fixture change")
    with pytest.raises((RuntimeLockError, PermissionError)):
        plan_runtime_transition(**update)
    assert verify_service_definition(**previous)["ok"]
