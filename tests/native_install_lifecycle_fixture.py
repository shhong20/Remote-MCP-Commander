"""Shared fixture-only signed install review and disabled service staging checks."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

from remote_mcp_commander.agent.credential_store import create_private_directory, create_token
from remote_mcp_commander.native_candidate import _venv_layout
from remote_mcp_commander.native_install_review import prepare_installation_review
from remote_mcp_commander.native_service_stage import (
    prepare_service_definition,
    verify_service_definition,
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
