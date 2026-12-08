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
from remote_mcp_commander.agent.windows_commit_intent import (
    CommitIntentStore,
    commit_binding_sha256,
    execute_reviewed_commit,
)
from remote_mcp_commander.agent.windows_interrupted_recovery import acknowledge_interruption
from remote_mcp_commander.agent.windows_paths import resolve_existing_windows_path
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
    return parser


def _root_for(record: RecoveryRecord, roots: list[Path]) -> Path:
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


def _confirm(action: str, record: RecoveryRecord) -> None:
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
        if not (
            settings.personal_mode and settings.windows_verified_read_enabled
            and settings.windows_replacement_prepare_enabled
        ):
            raise PermissionError("Windows replacement preparation must be configured")
        if args.action == "commit" and not settings.windows_commit_intent_enabled:
            raise PermissionError("commit intent is disabled in local settings")
        roots = allowed_roots(settings.allowed_roots)
        database = configured_recovery_journal_path(settings.windows_recovery_journal_path, roots)
        if database is None:
            raise PermissionError("existing protected journal outside exported roots is required")
        _dispatch(args, CommitIntentStore(RecoveryJournal(database)), roots)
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
