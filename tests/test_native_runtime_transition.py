from pathlib import Path

import pytest

from remote_mcp_commander import native_runtime_transition as transition
from remote_mcp_commander.runtime_lock import RuntimeLockError


def _options(root: Path, name: str, version: str):
    options = {
        "agent_id": "fixture", "gateway_ws": "wss://fixture.invalid/ws/agent/fixture",
        "credential": root / "credential",
    }
    for key in transition._PATHS:
        path = root / name / key
        path.mkdir(parents=True)
        options[key] = path
    for key in (
        "expected_inventory_sha256", "expected_review_sha256",
        "expected_base_sha256", "expected_launcher_sha256",
    ):
        options[key] = ("a" if name == "old" else "b") * 64
    options["fixture_version"] = version
    return options


@pytest.fixture
def pair(tmp_path, monkeypatch):
    old = _options(tmp_path, "old", "1.9.0")
    new = _options(tmp_path, "new", "1.10.0")

    def verify(**kwargs):
        return {
            "ok": True, "status": "disabled_definition_verified",
            "registered": False, "activated": False, "activation_ready": False,
            "definition_sha256": "c" * 64,
        }

    def audit(**kwargs):
        source = old if kwargs["destination"] == old["destination"] else new
        return {
            "ok": True, "baseline_matched": True,
            "inventory_sha256": source["expected_inventory_sha256"],
            "package_version": source["fixture_version"],
            "lock_sha256": source["expected_inventory_sha256"],
        }

    monkeypatch.setattr(transition, "verify_service_definition", verify)
    monkeypatch.setattr(transition, "audit_candidate", audit)
    return old, new


def test_update_and_explicit_rollback_are_read_only(pair):
    old, new = pair
    update = transition.plan_runtime_transition(previous=old, proposed=new, operation="update")
    assert update["previous_version"] == "1.9.0"
    assert update["proposed_version"] == "1.10.0"
    assert not update["applied"] and not update["activation_ready"]
    assert update == transition.plan_runtime_transition(
        previous=old, proposed=new, operation="update",
    )
    rollback = transition.plan_runtime_transition(previous=new, proposed=old, operation="rollback")
    assert rollback["plan_sha256"] != update["plan_sha256"]
    assert not rollback["live_service_verified"]


@pytest.mark.parametrize("operation", ["rollback", "activate"])
def test_reject_wrong_direction_or_operation(pair, operation):
    old, new = pair
    with pytest.raises((RuntimeLockError, ValueError)):
        transition.plan_runtime_transition(previous=old, proposed=new, operation=operation)


def test_reject_different_identity_or_overlapping_evidence(pair):
    old, new = pair
    with pytest.raises(RuntimeLockError, match="identity"):
        transition.plan_runtime_transition(
            previous=old, proposed=dict(new, agent_id="other"), operation="update",
        )
    with pytest.raises(RuntimeLockError, match="overlap"):
        transition.plan_runtime_transition(
            previous=old, proposed=dict(new, state_directory=old["state_directory"]),
            operation="update",
        )


def test_reject_unverified_service(pair, monkeypatch):
    old, new = pair
    monkeypatch.setattr(transition, "verify_service_definition", lambda **kwargs: {"ok": False})
    with pytest.raises(RuntimeLockError, match="definition rejected"):
        transition.plan_runtime_transition(previous=old, proposed=new, operation="update")
