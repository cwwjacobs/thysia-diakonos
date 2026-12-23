"""Durable SQLite run records, credit ledger, and payment deduplication."""

from __future__ import annotations

import fcntl
import json
import os
import sqlite3
import stat
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .billing import TOLERANCE_SECONDS

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id          TEXT PRIMARY KEY,
    tenant          TEXT NOT NULL,
    status          TEXT NOT NULL,
    engine          TEXT NOT NULL,
    request_json    TEXT NOT NULL,
    envelope_json   TEXT,
    projection_json TEXT,
    error           TEXT,
    created_at      TEXT NOT NULL,
    completed_at    TEXT
);
CREATE TABLE IF NOT EXISTS credits (
    tenant  TEXT PRIMARY KEY,
    balance INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS credit_ledger (
    entry_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant    TEXT NOT NULL,
    delta     INTEGER NOT NULL,
    reason    TEXT NOT NULL,
    reference TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ledger_reference ON credit_ledger (tenant, reference);
CREATE INDEX IF NOT EXISTS stripe_credits ON credit_ledger (created_at DESC) WHERE reason = 'stripe' AND delta > 0;
CREATE TABLE IF NOT EXISTS billing_events (
    event_id  TEXT PRIMARY KEY,
    payment_id TEXT,
    session_id TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS chain_heads (
    tenant TEXT PRIMARY KEY,
    envelope_hash TEXT NOT NULL
);
"""


class InsufficientCredits(RuntimeError):
    pass


class LegacyPaymentReview(RuntimeError):
    """A historical payment may already have been credited under a different event ID."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RunNotFound(KeyError):
    pass


def _error_code(value: str | None) -> str | None:
    """Expose only fixed codes, including on rows stored by an older service."""
    if value is None:
        return None
    code = value.partition(":")[0]
    return code if code in {"ENGINE_UNAVAILABLE", "RUN_INTERRUPTED"} else "ENGINE_FAILURE"


def _private_file(path: str, *, create: bool) -> None:
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags | (os.O_CREAT if create else 0), 0o600)
    except FileNotFoundError:
        if create:
            raise
        return
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("database must be a regular, unshared file")
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


class RunStore:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            # SQLite inherits the database permissions when creating sidecars.
            _private_file(self.path, create=True)
            for suffix in ("-wal", "-shm", "-journal"):
                _private_file(self.path + suffix, create=False)
        self._lock = threading.Lock()
        self._processing = False
        self._lease_fd: int | None = None
        self._connection = sqlite3.connect(self.path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.executescript(SCHEMA)
        with self._write() as db:
            if "tenant" not in {row["name"] for row in db.execute("PRAGMA table_info(runs)")}:
                db.execute("ALTER TABLE runs ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default'")
            db.execute("CREATE INDEX IF NOT EXISTS runs_tenant_created ON runs (tenant, created_at DESC)")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(billing_events)")}
            if "payment_id" not in columns:
                db.execute("ALTER TABLE billing_events ADD COLUMN payment_id TEXT")
            if "session_id" not in columns:
                db.execute("ALTER TABLE billing_events ADD COLUMN session_id TEXT")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS billing_payment ON billing_events (payment_id)")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS billing_session ON billing_events (session_id)")

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        # Start the transaction before any reads. Roll back on every exception,
        # including a failed ledger insert or a failure to commit.
        with self._lock, self._connection as db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def close(self) -> None:
        with self._lock:
            self._connection.close()
            self._release_lease()

    def _release_lease(self) -> None:
        if self._lease_fd is not None:
            os.close(self._lease_fd)
            self._lease_fd = None
        self._processing = False

    def begin_processing(self) -> None:
        """Only the sole worker owner can abandon a previous process's jobs."""
        with self._lock:
            if self._processing:
                raise ValueError("database already has a scan service")
            if self.path != ":memory:":
                self._lease_fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    fcntl.flock(self._lease_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    self._release_lease()
                    raise ValueError("cannot exclusively claim the scan database") from exc
            self._processing = True
        try:
            with self._write() as db:
                pending = db.execute(
                    "SELECT run_id FROM runs WHERE status IN ('queued', 'running')"
                ).fetchall()
                for row in pending:
                    self._fail(row["run_id"], "RUN_INTERRUPTED")
        except BaseException:
            self.end_processing()
            raise

    def end_processing(self) -> None:
        with self._lock:
            self._release_lease()

    def create_run(
        self, run_id: str, request: dict[str, Any], engine: str, tenant: str = "default", *, cost: int | None = None,
    ) -> None:
        """Commit the job, any charge and its ledger entry together."""
        with self._write() as db:
            if cost is not None:
                self._spend(tenant, cost, "inspection", run_id)
            db.execute(
                "INSERT INTO runs (run_id, tenant, status, engine, request_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (run_id, tenant, "queued", engine, json.dumps(request, sort_keys=True), _now()),
            )

    def set_status(self, run_id: str, status: str) -> None:
        if status != "running":
            raise ValueError("only a queued run can transition to running")
        with self._write() as db:
            cursor = db.execute("UPDATE runs SET status = 'running' WHERE run_id = ? AND status = 'queued'", (run_id,))
            if cursor.rowcount != 1:
                raise ValueError("run is not queued")

    def complete(self, run_id: str, envelope: dict[str, Any], projection: dict[str, Any]) -> None:
        with self._write() as db:
            cursor = db.execute(
                "UPDATE runs SET status = 'completed', envelope_json = ?, projection_json = ?, completed_at = ? "
                "WHERE run_id = ? AND status IN ('queued', 'running')",
                (json.dumps(envelope, sort_keys=True), json.dumps(projection, sort_keys=True), _now(), run_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("run is not active")
            # Completion can be out of submission order, including within one second.
            db.execute(
                "INSERT OR REPLACE INTO chain_heads (tenant, envelope_hash) SELECT tenant, ? FROM runs WHERE run_id = ?",
                (envelope["envelope_hash"], run_id),
            )
            if projection["verdict"] == "RUN_FAILED" or any(
                event["code"] == "RUN_FAILED" for event in envelope.get("events", [])
            ):
                self._refund(run_id)

    def _refund(self, run_id: str) -> None:
        # Use the actual debit, including for jobs created before this upgrade.
        # Never credit an uncharged job or pay twice for one charge.
        row = self._connection.execute(
            "SELECT r.tenant, -SUM(l.delta) AS owed FROM runs r JOIN credit_ledger l "
            "ON l.tenant = r.tenant AND l.reference = r.run_id "
            "WHERE r.run_id = ? AND l.reason IN ('inspection', 'refund') GROUP BY r.tenant",
            (run_id,),
        ).fetchone()
        if row and row["owed"] > 0:
            self._grant(row["tenant"], row["owed"], "refund", run_id)

    def _fail(self, run_id: str, error: str) -> None:
        cursor = self._connection.execute(
            "UPDATE runs SET status = 'failed', error = ?, completed_at = ? "
            "WHERE run_id = ? AND status IN ('queued', 'running')",
            (_error_code(error), _now(), run_id),
        )
        if cursor.rowcount == 1:
            self._refund(run_id)

    def fail(self, run_id: str, error: str) -> None:
        with self._write():
            self._fail(run_id, error)

    def _balance(self, tenant: str) -> int:
        row = self._connection.execute("SELECT balance FROM credits WHERE tenant = ?", (tenant,)).fetchone()
        return int(row["balance"]) if row else 0

    def balance(self, tenant: str) -> int:
        with self._lock:
            return self._balance(tenant)

    def _record_credit(self, tenant: str, delta: int, reason: str, reference: str | None) -> None:
        if reference is not None and (
            not isinstance(reference, str) or not 1 <= len(reference) <= 256 or not reference.isprintable()
        ):
            raise ValueError("reference must be a printable string of 1..256 characters")
        self._connection.execute(
            "INSERT INTO credit_ledger (tenant, delta, reason, reference, created_at) VALUES (?, ?, ?, ?, ?)",
            (tenant, delta, reason[:64], reference, _now()),
        )

    def _grant(self, tenant: str, amount: int, reason: str, reference: str | None) -> int:
        if not isinstance(amount, int) or isinstance(amount, bool) or not 1 <= amount <= 100000:
            raise ValueError("credit grant must be an integer in 1..100000")
        self._record_credit(tenant, amount, reason, reference)
        self._connection.execute(
            "INSERT INTO credits (tenant, balance) VALUES (?, ?) ON CONFLICT(tenant) DO UPDATE SET balance = balance + excluded.balance",
            (tenant, amount),
        )
        return self._balance(tenant)

    def grant(self, tenant: str, amount: int, reason: str, reference: str | None = None) -> int:
        with self._write():
            return self._grant(tenant, amount, reason, reference)

    def _spend(self, tenant: str, amount: int, reason: str, reference: str | None) -> int:
        if not isinstance(amount, int) or isinstance(amount, bool) or not 1 <= amount <= 100000:
            raise ValueError("credit spend must be an integer in 1..100000")
        cursor = self._connection.execute(
            "UPDATE credits SET balance = balance - ? WHERE tenant = ? AND balance >= ?",
            (amount, tenant, amount),
        )
        if cursor.rowcount != 1:
            raise InsufficientCredits(tenant)
        self._record_credit(tenant, -amount, reason, reference)
        return self._balance(tenant)

    def spend(self, tenant: str, amount: int, reason: str, reference: str | None = None) -> int:
        with self._write():
            return self._spend(tenant, amount, reason, reference)

    def credit_snapshot(self, tenant: str, limit: int = 50) -> dict[str, Any]:
        """Read the balance and ledger from one SQLite snapshot."""
        limit = max(1, min(int(limit), 200))
        with self._lock, self._connection as db:
            db.execute("BEGIN")
            balance = self._balance(tenant)
            rows = db.execute(
                "SELECT entry_id, tenant, delta, reason, reference, created_at FROM credit_ledger WHERE tenant = ? ORDER BY entry_id DESC LIMIT ?",
                (tenant, limit),
            ).fetchall()
        return {"tenant": tenant, "balance": balance, "ledger": [dict(row) for row in rows]}

    def ledger(self, tenant: str, limit: int = 50) -> list[dict[str, Any]]:
        return self.credit_snapshot(tenant, limit)["ledger"]

    def grant_payment(
        self, event_id: str, payment_id: str, tenant: str, amount: int, *, session_id: str, session_created: int,
    ) -> int | None:
        """Atomically apply a verified purchase once across retries and event types."""
        if not all(isinstance(value, str) and value for value in (event_id, payment_id, session_id)):
            raise ValueError("event, payment and checkout session IDs are required")
        if type(session_created) is not int or session_created <= 0:
            raise ValueError("session creation timestamp is required")
        with self._write() as db:
            cursor = db.execute(
                "INSERT INTO billing_events (event_id, payment_id, session_id, created_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
                (event_id, payment_id, session_id, _now()),
            )
            if cursor.rowcount != 1:
                # A replay of a legacy event can populate its missing purchase IDs.
                db.execute(
                    "UPDATE OR IGNORE billing_events SET payment_id = ?, session_id = ? "
                    "WHERE event_id = ? AND payment_id IS NULL AND session_id IS NULL",
                    (payment_id, session_id, event_id),
                )
                return None

            # Old ledgers tracked only event IDs. A later event may concern
            # the very same payment. Only the session's creation time can
            # exclude it, not the delivery time of an asynchronous event.
            legacy = db.execute(
                "SELECT l.created_at FROM credit_ledger l LEFT JOIN billing_events b ON b.event_id = l.reference "
                "WHERE l.reason = 'stripe' AND l.delta > 0 "
                "AND (b.payment_id IS NULL OR b.session_id IS NULL OR l.reference = ?) "
                "ORDER BY l.created_at DESC LIMIT 1",
                (event_id,),
            ).fetchone()
            if legacy is not None:
                try:
                    last_grant = datetime.strptime(legacy["created_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                except ValueError as exc:
                    raise LegacyPaymentReview from exc
                if session_created <= last_grant.timestamp() + TOLERANCE_SECONDS:
                    raise LegacyPaymentReview
            return self._grant(tenant, amount, "stripe", event_id)

    def latest_envelope_hash(self, tenant: str = "default") -> str:
        with self._lock:
            head = self._connection.execute(
                "SELECT envelope_hash FROM chain_heads WHERE tenant = ?", (tenant,)
            ).fetchone()
            if head is not None:
                return head["envelope_hash"]
            # Existing installations stored only timestamp and submission order.
            row = self._connection.execute(
                "SELECT envelope_json FROM runs WHERE tenant = ? AND envelope_json IS NOT NULL ORDER BY completed_at DESC, rowid DESC LIMIT 1",
                (tenant,),
            ).fetchone()
        if row is None:
            return "NONE"
        return json.loads(row["envelope_json"])["envelope_hash"]

    def get(self, run_id: str, tenant: str | None = None) -> dict[str, Any]:
        with self._lock:
            row = self._connection.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None or (tenant is not None and row["tenant"] != tenant):
            raise RunNotFound(run_id)
        record = dict(row)
        record["error"] = _error_code(record["error"])
        for field in ("request_json", "envelope_json", "projection_json"):
            record[field.removesuffix("_json")] = json.loads(record.pop(field)) if record[field] else None
        return record

    def list_runs(self, limit: int = 50, tenant: str | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        query = "SELECT run_id, tenant, status, engine, error, created_at, completed_at FROM runs"
        parameters: tuple[Any, ...] = ()
        if tenant is not None:
            query += " WHERE tenant = ?"
            parameters = (tenant,)
        query += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
        with self._lock:
            rows = self._connection.execute(query, (*parameters, limit)).fetchall()
        return [dict(row, error=_error_code(row["error"])) for row in rows]
