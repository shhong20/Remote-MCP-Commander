"""Inspect interrupted local file operations without replaying any mutation."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_recovery_journal import RecoveryJournal
from remote_mcp_commander.agent.windows_replace_commit import (
    ReplacementInspection,
    inspect_replacement,
)


@dataclass(frozen=True)
class InterruptedRecovery:
    transaction_id: str
    recorded_state: str
    artifacts: ReplacementInspection
    recommendation: str


def inspect_interrupted(
    journal: RecoveryJournal, transaction_id: str, configured_root: Path,
) -> InterruptedRecovery:
    record = journal.get(transaction_id)
    if record.state not in {
        "replace_started", "review_required", "restore_started", "restore_review_required",
    }:
        raise ValueError("transaction is not interrupted or under review")
    observed = inspect_replacement(record, configured_root)
    if observed.original == "missing" and observed.recovery == "original":
        recommendation = "review_create_only_restore"
    elif observed == ReplacementInspection("replacement", "original", "missing", "original"):
        recommendation = "review_completed_replacement"
    elif observed.original == "original" and observed.recovery == "original":
        recommendation = "review_preserved_original"
    else:
        recommendation = "manual_investigation"
    return InterruptedRecovery(transaction_id, record.state, observed, recommendation)


def acknowledge_interruption(
    journal: RecoveryJournal,
    transaction_id: str,
    configured_root: Path,
    *,
    exclusive_maintenance: bool = False,
) -> InterruptedRecovery:
    """Record review-required only, after the operator has stopped all workers.

    This is not an enforced process lock. Never infer a completed commit from
    the artifact snapshot, replay a rename, or perform an automatic restore.
    """
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    report = inspect_interrupted(journal, transaction_id, configured_root)
    transitions = {
        "replace_started": "review_required",
        "restore_started": "restore_review_required",
    }
    target = transitions.get(report.recorded_state)
    if target is None:
        raise ValueError("transaction is already under review")
    journal.advance(transaction_id, report.recorded_state, target)
    return inspect_interrupted(journal, transaction_id, configured_root)
