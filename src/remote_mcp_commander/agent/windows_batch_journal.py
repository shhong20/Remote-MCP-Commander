"""Local write-ahead directory batch journal; inspection never changes files."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path

from remote_mcp_commander.agent.windows_directory_batch import (
    DirectoryPathPlan,
    TreeCopyPlan,
    _base,
    _directory_stamp,
    _within,
    create_directory_path,
    execute_tree_copy,
    plan_directory_path,
    plan_tree_copy,
)
from remote_mcp_commander.agent.windows_recovery_journal import (
    RecoveryJournal,
    _snapshot_metadata,
)

Plan = DirectoryPathPlan | TreeCopyPlan


@dataclass(frozen=True)
class BatchRecord:
    transaction_id: str
    root: str
    operation: str
    plan_json: str
    plan_sha256: str
    state: str


@dataclass(frozen=True)
class BatchStep:
    ordinal: int
    path: str
    kind: str
    state: str
    receipt: str | None


@dataclass(frozen=True)
class BatchObservation:
    ordinal: int
    path: str
    kind: str
    recorded_state: str
    observed: str
    evidence_sha256: str | None = None


@dataclass(frozen=True)
class BatchReview:
    transaction_id: str
    review_sha256: str
    review_json: str
    acknowledged_at_unix: float


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _plan_data(plan: Plan) -> tuple[str, str, list[tuple[str, str]]]:
    if isinstance(plan, DirectoryPathPlan):
        operation = "mkdir"
        steps = [(path, "directory") for path in plan.missing]
        if not 1 <= len(steps) <= 8:
            raise ValueError("invalid directory plan length")
    else:
        operation = "copy"
        steps = [
            (str(Path(plan.destination).joinpath(*entry.relative)), entry.kind)
            for entry in plan.entries
        ]
        if not 1 <= len(steps) <= 64:
            raise ValueError("invalid tree copy plan length")
    encoded = _json({"version": 1, "operation": operation, "plan": asdict(plan)})
    return operation, encoded, steps


class DirectoryBatchJournal:
    """Separate tables in the existing protected operator-owned SQLite database."""

    def __init__(self, journal: RecoveryJournal) -> None:
        self.journal = journal
        with closing(journal._connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS directory_batch (
                    transaction_id TEXT PRIMARY KEY,
                    root TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    plan_json TEXT NOT NULL,
                    plan_sha256 TEXT NOT NULL,
                    state TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS directory_batch_step (
                    transaction_id TEXT NOT NULL,
                    ordinal INTEGER NOT NULL,
                    path TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    state TEXT NOT NULL,
                    receipt TEXT,
                    PRIMARY KEY (transaction_id, ordinal)
                );
                CREATE TABLE IF NOT EXISTS directory_batch_review (
                    transaction_id TEXT PRIMARY KEY,
                    review_sha256 TEXT NOT NULL,
                    review_json TEXT NOT NULL,
                    acknowledged_at_unix REAL NOT NULL
                );
            """)

    def begin(self, plan: Plan, *, transaction_id: str | None = None) -> BatchRecord:
        operation, encoded, steps = _plan_data(plan)
        identifier = secrets.token_hex(16) if transaction_id is None else transaction_id
        if not re.fullmatch(r"[0-9a-f]{32}", identifier):
            raise ValueError("invalid directory batch identifier")
        record = BatchRecord(identifier, plan.root, operation, encoded, _digest(encoded), "running")
        with closing(self.journal._connect()) as db, db:
            db.execute(
                "INSERT INTO directory_batch VALUES (?, ?, ?, ?, ?, ?)",
                tuple(asdict(record).values()),
            )
            db.executemany(
                "INSERT INTO directory_batch_step VALUES (?, ?, ?, ?, 'pending', NULL)",
                [(identifier, i, path, kind) for i, (path, kind) in enumerate(steps)],
            )
        return record

    def get(self, identifier: str) -> BatchRecord:
        if not re.fullmatch(r"[0-9a-f]{32}", identifier):
            raise ValueError("invalid directory batch identifier")
        with closing(self.journal._connect()) as db:
            row = db.execute(
                "SELECT * FROM directory_batch WHERE transaction_id = ?", (identifier,),
            ).fetchone()
        if row is None:
            raise KeyError("directory batch not found")
        record = BatchRecord(**dict(row))
        if (
            record.state not in {"running", "completed", "review_acknowledged"}
            or record.operation not in {"mkdir", "copy"}
            or _digest(record.plan_json) != record.plan_sha256
        ):
            raise ValueError("invalid directory batch record")
        return record

    def list_records(self, *, limit: int = 100) -> list[BatchRecord]:
        if not 1 <= limit <= 1000:
            raise ValueError("invalid directory batch listing limit")
        with closing(self.journal._connect()) as db:
            rows = db.execute(
                "SELECT transaction_id FROM directory_batch ORDER BY transaction_id LIMIT ?",
                (limit,),
            ).fetchall()
        return [self.get(row[0]) for row in rows]

    def steps(self, identifier: str) -> list[BatchStep]:
        record = self.get(identifier)
        with closing(self.journal._connect()) as db:
            rows = db.execute(
                "SELECT ordinal, path, kind, state, receipt FROM directory_batch_step "
                "WHERE transaction_id = ? ORDER BY ordinal", (identifier,),
            ).fetchall()
        steps = [BatchStep(**dict(row)) for row in rows]
        limit = 8 if record.operation == "mkdir" else 64
        if not 1 <= len(steps) <= limit or any(
            step.ordinal != i or step.kind not in {"file", "directory"}
            or step.state not in {"pending", "started", "recorded"}
            or (step.state == "recorded") != (step.receipt is not None)
            for i, step in enumerate(steps)
        ):
            raise ValueError("invalid directory batch steps")
        states = [step.state for step in steps]
        if states != sorted(states, key=("recorded", "started", "pending").index):
            raise ValueError("invalid directory batch step order")
        if states.count("started") > 1 or (
            record.state == "completed" and any(state != "recorded" for state in states)
        ):
            raise ValueError("invalid directory batch state")
        return steps

    def start_step(self, identifier: str, ordinal: int, path: str, kind: str) -> None:
        with closing(self.journal._connect()) as db, db:
            result = db.execute(
                "UPDATE directory_batch_step SET state = 'started' "
                "WHERE transaction_id = ? AND ordinal = ? AND path = ? AND kind = ? "
                "AND state = 'pending' AND EXISTS (SELECT 1 FROM directory_batch "
                "WHERE transaction_id = ? AND state = 'running') "
                "AND NOT EXISTS (SELECT 1 FROM directory_batch_step WHERE transaction_id = ? "
                "AND ordinal < ? AND state != 'recorded')",
                (identifier, ordinal, path, kind, identifier, identifier, ordinal),
            )
            if result.rowcount != 1:
                raise ValueError("directory batch step changed")

    def record_step(self, identifier: str, ordinal: int, receipt: str) -> None:
        with closing(self.journal._connect()) as db, db:
            result = db.execute(
                "UPDATE directory_batch_step SET state = 'recorded', receipt = ? "
                "WHERE transaction_id = ? AND ordinal = ? AND state = 'started' "
                "AND EXISTS (SELECT 1 FROM directory_batch "
                "WHERE transaction_id = ? AND state = 'running')",
                (receipt, identifier, ordinal, identifier),
            )
            if result.rowcount != 1:
                raise ValueError("directory batch step was not started")

    def get_review(self, identifier: str) -> BatchReview | None:
        self.get(identifier)
        with closing(self.journal._connect()) as db:
            row = db.execute(
                "SELECT * FROM directory_batch_review WHERE transaction_id = ?", (identifier,),
            ).fetchone()
        if row is None:
            return None
        review = BatchReview(**dict(row))
        if _digest(review.review_json) != review.review_sha256:
            raise ValueError("invalid batch review digest")
        return review

    def acknowledge(
        self, record: BatchRecord, steps: list[BatchStep],
        observations: tuple[BatchObservation, ...],
    ) -> BatchReview:
        """Atomically close an incomplete journal for review, not as completed."""
        if record.state != "running":
            raise PermissionError("only an incomplete batch can be acknowledged")
        encoded = _review_json(record, steps, observations)
        review = BatchReview(record.transaction_id, _digest(encoded), encoded, time.time())
        with closing(self.journal._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM directory_batch WHERE transaction_id = ?",
                (record.transaction_id,),
            ).fetchone()
            rows = db.execute(
                "SELECT ordinal, path, kind, state, receipt FROM directory_batch_step "
                "WHERE transaction_id = ? ORDER BY ordinal", (record.transaction_id,),
            ).fetchall()
            if (
                row is None or BatchRecord(**dict(row)) != record
                or [BatchStep(**dict(item)) for item in rows] != steps
            ):
                raise PermissionError("batch journal changed during review")
            db.execute(
                "INSERT INTO directory_batch_review VALUES (?, ?, ?, ?)",
                tuple(asdict(review).values()),
            )
            db.execute(
                "UPDATE directory_batch SET state = 'review_acknowledged' "
                "WHERE transaction_id = ? AND state = 'running'", (record.transaction_id,),
            )
        return review

    def complete(self, identifier: str) -> None:
        with closing(self.journal._connect()) as db, db:
            result = db.execute(
                "UPDATE directory_batch SET state = 'completed' WHERE transaction_id = ? "
                "AND state = 'running' AND EXISTS (SELECT 1 FROM directory_batch_step "
                "WHERE transaction_id = ?) AND NOT EXISTS (SELECT 1 FROM directory_batch_step "
                "WHERE transaction_id = ? AND state != 'recorded')",
                (identifier, identifier, identifier),
            )
            if result.rowcount != 1:
                raise ValueError("directory batch is incomplete")


def _receipt(raw: str, kind: str, base: Path) -> dict[str, object]:
    path = _within(raw, base)
    if kind == "directory":
        stamp = _directory_stamp(path, base)
        return asdict(stamp)
    _, identity, digest, security = _snapshot_metadata(str(path), base)
    return {
        "path": str(path), "volume": identity.volume, "file_index": str(identity.index),
        "size": identity.size, "sha256": digest, "security_sha256": security,
        "attributes": identity.attributes,
    }


def run_journaled_batch(
    store: DirectoryBatchJournal, plan: Plan, root: Path, *, exclusive_maintenance: bool = False,
    transaction_id: str | None = None,
) -> BatchRecord:
    """Run a fresh local plan once, preserving every committed phase on interruption."""
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    if os.name != "nt":
        raise OSError("Windows directory batch unavailable")
    base = _base(root)
    current: Plan
    if isinstance(plan, DirectoryPathPlan):
        current = plan_directory_path(plan.target, base)
    else:
        current = plan_tree_copy(plan.source, plan.destination, base)
    if current != plan:
        raise PermissionError("directory batch plan changed")
    record = store.begin(plan, transaction_id=transaction_id)
    ordinal = 0

    def before(path: str, kind: str) -> None:
        store.start_step(record.transaction_id, ordinal, path, kind)

    def after(path: str, kind: str) -> None:
        nonlocal ordinal
        receipt = _receipt(path, kind, base)
        if isinstance(plan, TreeCopyPlan):
            entry = plan.entries[ordinal]
            if (
                receipt["security_sha256"] != entry.security_sha256
                or receipt["volume"] != entry.volume
                or (kind == "file" and (
                    receipt["sha256"] != entry.sha256 or receipt["size"] != entry.size
                ))
            ):
                raise PermissionError("batch output requires local review")
        store.record_step(record.transaction_id, ordinal, _json(receipt))
        ordinal += 1

    if isinstance(plan, DirectoryPathPlan):
        create_directory_path(
            plan, base, exclusive_maintenance=True, _before_step=before, _after_step=after,
        )
    else:
        execute_tree_copy(
            plan, base, exclusive_maintenance=True, _before_step=before, _after_step=after,
        )
    store.complete(record.transaction_id)
    return store.get(record.transaction_id)


def inspect_directory_batch(
    store: DirectoryBatchJournal, identifier: str, root: Path,
) -> tuple[BatchRecord, tuple[BatchObservation, ...]]:
    """Read-only per-name evidence, not a resume, rollback or cleanup authorization."""
    record = store.get(identifier)
    base = _base(root)
    if str(base) != record.root:
        raise PermissionError("directory batch root differs from configured root")
    observations = []
    for step in store.steps(identifier):
        evidence = None
        try:
            receipt = _json(_receipt(step.path, step.kind, base))
            evidence = _digest(receipt)
            if step.receipt is None:
                observed = "unrecorded_present"
            else:
                observed = "verified" if receipt == step.receipt else "changed"
        except FileNotFoundError:
            observed = "missing"
        except (OSError, ValueError, RuntimeError):
            observed = "unavailable"
        observations.append(BatchObservation(
            step.ordinal, step.path, step.kind, step.state, observed, evidence,
        ))
    return record, tuple(observations)


def _review_json(
    record: BatchRecord, steps: list[BatchStep], observations: tuple[BatchObservation, ...],
) -> str:
    return _json({
        "version": 1, "record": asdict(record),
        "steps": [asdict(step) for step in steps],
        "observations": [asdict(item) for item in observations],
    })


def directory_batch_review(
    store: DirectoryBatchJournal, identifier: str, root: Path,
) -> tuple[BatchRecord, list[BatchStep], tuple[BatchObservation, ...], str]:
    """Capture a stable journal snapshot and fresh per-name evidence."""
    record = store.get(identifier)
    steps = store.steps(identifier)
    observed_record, observations = inspect_directory_batch(store, identifier, root)
    if (
        observed_record != record or store.get(identifier) != record
        or store.steps(identifier) != steps
        or [(item.ordinal, item.path, item.kind, item.recorded_state) for item in observations]
        != [(step.ordinal, step.path, step.kind, step.state) for step in steps]
    ):
        raise PermissionError("batch journal changed during inspection")
    return record, steps, observations, _digest(_review_json(record, steps, observations))


def acknowledge_directory_batch(
    store: DirectoryBatchJournal, identifier: str, root: Path, *,
    expected_review_sha256: str, exclusive_maintenance: bool = False,
) -> BatchReview:
    """Record operator review of an incomplete batch, without touching workspace files."""
    if not exclusive_maintenance:
        raise PermissionError("exclusive local maintenance is required")
    record, steps, observations, digest = directory_batch_review(store, identifier, root)
    if not secrets.compare_digest(expected_review_sha256, digest):
        raise PermissionError("batch evidence changed during review")
    return store.acknowledge(record, steps, observations)
