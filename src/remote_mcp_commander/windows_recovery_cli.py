"""Local operator console for reviewing Windows replacement transactions."""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sqlite3
import sys
import time
from dataclasses import asdict
from pathlib import Path

from remote_mcp_commander.agent.file_ops import allowed_roots
from remote_mcp_commander.agent.windows_batch_journal import (
    BatchRecord,
    DirectoryBatchJournal,
    acknowledge_directory_batch,
    directory_batch_review,
)
from remote_mcp_commander.agent.windows_commit_intent import (
    CommitIntentStore,
    commit_binding_sha256,
    execute_reviewed_commit,
)
from remote_mcp_commander.agent.windows_directory_intent import (
    DirectoryIntent,
    DirectoryIntentStore,
    execute_reviewed_directory_intent,
    review_directory_intent,
)
from remote_mcp_commander.agent.windows_interrupted_recovery import acknowledge_interruption
from remote_mcp_commander.agent.windows_paths import resolve_existing_windows_path
from remote_mcp_commander.agent.windows_quarantine import (
    QuarantineJournal,
    QuarantineRecord,
    inspect_quarantine,
    reconcile_quarantine,
    reconciliation_target,
    restore_quarantined_file,
)
from remote_mcp_commander.agent.windows_recovery_journal import (
    RecoveryJournal,
    RecoveryRecord,
)
from remote_mcp_commander.agent.windows_remote_prepare import (
    configured_recovery_journal_path,
    inspect_approved_replacement,
)
from remote_mcp_commander.agent.windows_restore import restore_missing_original
from remote_mcp_commander.config import get_settings
from remote_mcp_commander.protocol import ReplacementStatusRequest


def _transaction_id(value: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{32}", value):
        raise argparse.ArgumentTypeError("expected a 32-character transaction ID")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Local Windows recovery review. Never a remote execution endpoint.",
    )
    sub = parser.add_subparsers(dest="action", required=True)
    listing = sub.add_parser("list", help="List journal records in current workspace roots")
    listing.add_argument("--limit", type=int, default=100, choices=range(1, 1001))
    for action in ("inspect", "commit", "acknowledge", "restore"):
        command = sub.add_parser(action)
        command.add_argument("transaction_id", type=_transaction_id)
    qlist = sub.add_parser("quarantine-list", help="List logical deletion records")
    qlist.add_argument("--limit", type=int, default=100, choices=range(1, 1001))
    for action in ("quarantine-inspect", "quarantine-reconcile", "quarantine-restore"):
        command = sub.add_parser(action)
        command.add_argument("transaction_id", type=_transaction_id)
    blist = sub.add_parser("batch-list", help="List directory batch records")
    blist.add_argument("--limit", type=int, default=100, choices=range(1, 1001))
    for action in ("batch-inspect", "batch-acknowledge"):
        command = sub.add_parser(action)
        command.add_argument("transaction_id", type=_transaction_id)
    ilist = sub.add_parser("batch-intent-list", help="List approved directory intents")
    ilist.add_argument("--limit", type=int, default=100, choices=range(1, 1001))
    for action in ("batch-intent-inspect", "batch-execute"):
        command = sub.add_parser(action)
        command.add_argument("transaction_id", type=_transaction_id)
    return parser


def _root_for(
    record: RecoveryRecord | QuarantineRecord | BatchRecord | DirectoryIntent,
    roots: list[Path],
) -> Path:
    for item in roots:
        base = resolve_existing_windows_path(str(item))
        if str(base) == record.root:
            return base
    raise PermissionError("transaction is outside configured roots")


def _emit(value: object) -> None:
    print(json.dumps(value, ensure_ascii=True, indent=2))


def _intent_view(store: CommitIntentStore, record: RecoveryRecord) -> dict:
    intent = store.get(record.transaction_id)
    if intent is None:
        return {"state": "missing"}
    if not secrets.compare_digest(intent.binding_sha256, commit_binding_sha256(record)):
        state = "binding_mismatch"
    elif intent.claimed:
        state = "claimed"
    elif intent.expires_at <= time.time():
        state = "expired"
    else:
        state = "awaiting_local_review"
    return {"state": state, "expires_at_unix": intent.expires_at}


def _review(store: CommitIntentStore, record: RecoveryRecord, roots: list[Path]) -> dict:
    status = inspect_approved_replacement(
        ReplacementStatusRequest(
            request_id="local-review", transaction_id=record.transaction_id,
        ),
        roots=roots, journal=store.journal, enabled=True,
    )
    if status.rejected or store.journal.get(record.transaction_id) != record:
        raise PermissionError("transaction inspection failed or record changed")
    return {
        "transaction": asdict(record),
        "artifacts": status.model_dump(),
        "intent": _intent_view(store, record),
    }


def _confirm(
    action: str, record: RecoveryRecord | QuarantineRecord | BatchRecord | DirectoryIntent,
) -> None:
    # A TTY is a usability check, not proof that a process is physically local.
    # Never allow a noninteractive --yes or piped confirmation.
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise PermissionError("an interactive operator terminal is required")
    challenge = f"{action.upper()} {record.transaction_id}"
    print(
        "Stop the Agent and all competing writers before proceeding. "
        "This command does not enforce an OS-wide exclusive lock."
    )
    print("Review the exact target, hashes, and artifact states above.")
    typed = input(f"Type {challenge} to confirm exclusive maintenance: ")
    if not secrets.compare_digest(typed, challenge):
        raise PermissionError("operator confirmation did not match")


def _dispatch_quarantine(
    args: argparse.Namespace, store: QuarantineJournal, roots: list[Path],
) -> None:
    if args.action == "quarantine-list":
        rows = []
        for record in store.list_records(limit=args.limit):
            try:
                _root_for(record, roots)
            except (OSError, ValueError):
                continue
            rows.append(asdict(record))
        _emit({"records": rows, "scan_limit": args.limit})
        return

    record = store.get(args.transaction_id)
    root = _root_for(record, roots)
    report = inspect_quarantine(store, record.transaction_id, root)
    target = reconciliation_target(report)
    _emit({
        "transaction": asdict(record),
        "quarantined_path": str(record.quarantined_path),
        "artifacts": asdict(report),
        "suggested_recorded_state": target,
    })
    if args.action == "quarantine-inspect":
        return
    if args.action == "quarantine-reconcile":
        if target is None:
            raise PermissionError("manual investigation required; no safe reconciliation")
        _confirm("RECONCILE-" + target, record)
        if store.get(record.transaction_id) != record:
            raise PermissionError("transaction changed during review")
        result = reconcile_quarantine(
            store, record.transaction_id, root, expected_report=report,
            confirmed_state=target, exclusive_maintenance=True,
        )
    elif args.action == "quarantine-restore":
        if (
            record.state != "quarantined" or report.original != "missing"
            or report.quarantined != "verified"
        ):
            raise PermissionError("confirmed quarantine and vacant original path required")
        _confirm("quarantine-restore", record)
        if store.get(record.transaction_id) != record:
            raise PermissionError("transaction changed during review")
        result = restore_quarantined_file(
            store, record.transaction_id, root, exclusive_maintenance=True,
        )
    else:
        raise ValueError("unsupported quarantine operation")
    _emit(asdict(result))


def _dispatch_directory_intent(
    args: argparse.Namespace, store: DirectoryIntentStore, roots: list[Path],
) -> None:
    if args.action == "batch-intent-list":
        rows = []
        for intent in store.list_records(limit=args.limit):
            try:
                _root_for(intent, roots)
            except (OSError, ValueError):
                continue
            rows.append(asdict(intent))
        _emit({"records": rows, "scan_limit": args.limit})
        return
    intent = store.get(args.transaction_id)
    _root_for(intent, roots)
    if args.action == "batch-intent-inspect":
        _emit(asdict(intent))
        return
    if args.action != "batch-execute":
        raise ValueError("unsupported directory intent operation")
    current, _, plan = review_directory_intent(store, intent.transaction_id, roots)
    if current != intent:
        raise PermissionError("directory intent changed during review")
    _emit({"intent": asdict(intent), "plan": asdict(plan)})
    _confirm("batch-execute", intent)
    if store.get(intent.transaction_id) != intent:
        raise PermissionError("directory intent changed during confirmation")
    batch = execute_reviewed_directory_intent(
        store, intent.transaction_id, roots,
        confirmed_sha256=intent.plan_sha256, exclusive_maintenance=True,
    )
    _emit({"transaction_id": batch.transaction_id, "state": batch.state})


def _dispatch_batch(
    args: argparse.Namespace, store: DirectoryBatchJournal, roots: list[Path],
) -> None:
    if args.action == "batch-list":
        rows = []
        for record in store.list_records(limit=args.limit):
            try:
                _root_for(record, roots)
            except (OSError, ValueError):
                continue
            rows.append({
                "transaction_id": record.transaction_id, "root": record.root,
                "operation": record.operation, "state": record.state,
                "plan_sha256": record.plan_sha256,
            })
        _emit({"records": rows, "scan_limit": args.limit})
        return
    record = store.get(args.transaction_id)
    root = _root_for(record, roots)
    current, steps, observations, digest = directory_batch_review(
        store, record.transaction_id, root,
    )
    if current != record:
        raise PermissionError("batch record changed during inspection")
    prior = store.get_review(record.transaction_id)
    _emit({
        "transaction": asdict(record),
        "steps": [asdict(step) for step in steps],
        "observations": [asdict(item) for item in observations],
        "review_sha256": digest,
        "previous_review": asdict(prior) if prior else None,
        "scope": "planned names only; unexpected children and staging files not inspected",
        "acknowledgement_only": True,
    })
    if args.action == "batch-inspect":
        return
    if args.action != "batch-acknowledge" or record.state != "running":
        raise PermissionError("only an incomplete batch can be acknowledged")
    _confirm("batch-acknowledge", record)
    review = acknowledge_directory_batch(
        store, record.transaction_id, root, expected_review_sha256=digest,
        exclusive_maintenance=True,
    )
    _emit({
        "state": "review_acknowledged", "review_sha256": review.review_sha256,
        "filesystem_changed": False,
    })


def _dispatch(args: argparse.Namespace, store: CommitIntentStore, roots: list[Path]) -> None:
    journal = store.journal
    if args.action == "list":
        rows = []
        for record in journal.pending(limit=args.limit):
            try:
                _root_for(record, roots)
            except (OSError, ValueError):
                continue
            rows.append({
                "transaction_id": record.transaction_id,
                "original": record.original,
                "state": record.state,
                "intent": _intent_view(store, record),
            })
        _emit({"records": rows, "scan_limit": args.limit})
        return

    record = journal.get(args.transaction_id)
    root = _root_for(record, roots)
    review = _review(store, record, roots)
    _emit(review)
    if args.action == "inspect":
        return

    status = review["artifacts"]
    if args.action == "commit":
        if not status["ready_for_review"] or review["intent"]["state"] != "awaiting_local_review":
            raise PermissionError("prepared artifacts and a fresh approved intent are required")
    elif args.action == "acknowledge":
        if record.state not in {"replace_started", "restore_started"}:
            raise PermissionError("only an interrupted in-progress operation can be acknowledged")
    elif args.action == "restore":
        if (
            record.state != "review_required" or status["original"] != "missing"
            or status["recovery"] != "original"
        ):
            raise PermissionError("restoration requires a missing original and verified backup")
    else:
        raise ValueError("unsupported local operation")

    _confirm(args.action, record)
    if journal.get(record.transaction_id) != record:
        raise PermissionError("transaction changed during operator review")
    if args.action == "commit":
        observed = execute_reviewed_commit(
            store, record.transaction_id, root,
            confirmed_binding=commit_binding_sha256(record), exclusive_maintenance=True,
        )
        _emit({"state": "replaced", "artifacts": asdict(observed)})
    elif args.action == "acknowledge":
        report = acknowledge_interruption(
            journal, record.transaction_id, root, exclusive_maintenance=True,
        )
        _emit(asdict(report))
    elif args.action == "restore":
        path = restore_missing_original(
            journal, record.transaction_id, root, exclusive_maintenance=True,
        )
        _emit({"state": "restored", "path": path})


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if os.name != "nt":
            raise OSError("Windows recovery console is only available on native Windows")
        settings = get_settings()
        if not (settings.personal_mode and settings.windows_verified_read_enabled):
            raise PermissionError("Windows personal mode and verified reads must be configured")
        if (
            not args.action.startswith("batch-")
            and not settings.windows_replacement_prepare_enabled
        ):
            raise PermissionError("Windows replacement preparation must be configured")
        if args.action == "commit" and not settings.windows_commit_intent_enabled:
            raise PermissionError("commit intent is disabled in local settings")
        if args.action == "batch-execute" and not (
            settings.windows_directory_plan_enabled and settings.windows_directory_intent_enabled
        ):
            raise PermissionError("directory execution intent is disabled in local settings")
        roots = allowed_roots(settings.allowed_roots)
        database = configured_recovery_journal_path(settings.windows_recovery_journal_path, roots)
        if database is None:
            raise PermissionError("existing protected journal outside exported roots is required")
        journal = RecoveryJournal(database)
        if args.action.startswith("batch-intent-") or args.action == "batch-execute":
            _dispatch_directory_intent(args, DirectoryIntentStore(journal), roots)
        elif args.action.startswith("batch-"):
            _dispatch_batch(args, DirectoryBatchJournal(journal), roots)
        elif args.action.startswith("quarantine-"):
            _dispatch_quarantine(args, QuarantineJournal(journal), roots)
        else:
            _dispatch(args, CommitIntentStore(journal), roots)
        return 0
    except (KeyError, OSError, ValueError, RuntimeError, sqlite3.Error, EOFError) as exc:
        print(f"Recovery operation rejected: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted; inspect local journal before retrying.", file=sys.stderr)
        return 130


def run() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    run()
