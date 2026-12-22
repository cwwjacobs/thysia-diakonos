"""SQLite-backed run store.

The evidence envelopes are the canonical record; this database is a
discardable, rebuildable index over them, as the kernel doctrine requires.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id          TEXT PRIMARY KEY,
    status          TEXT NOT NULL,
    engine          TEXT NOT NULL,
    request_json    TEXT NOT NULL,
    envelope_json   TEXT,
    projection_json TEXT,
    error           TEXT,
    created_at      TEXT NOT NULL,
    completed_at    TEXT
);
CREATE INDEX IF NOT EXISTS runs_created ON runs (created_at DESC);
"""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RunNotFound(KeyError):
    pass


class RunStore:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._connection = sqlite3.connect(self.path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        with self._lock:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.executescript(SCHEMA)
            self._connection.commit()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def create_run(self, run_id: str, request: dict[str, Any], engine: str) -> None:
        with self._lock:
            self._connection.execute(
                "INSERT INTO runs (run_id, status, engine, request_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (run_id, "queued", engine, json.dumps(request, sort_keys=True), _now()),
            )
            self._connection.commit()

    def set_status(self, run_id: str, status: str) -> None:
        with self._lock:
            self._connection.execute("UPDATE runs SET status = ? WHERE run_id = ?", (status, run_id))
            self._connection.commit()

    def complete(self, run_id: str, envelope: dict[str, Any], projection: dict[str, Any]) -> None:
        with self._lock:
            self._connection.execute(
                "UPDATE runs SET status = 'completed', envelope_json = ?, projection_json = ?, completed_at = ? WHERE run_id = ?",
                (json.dumps(envelope, sort_keys=True), json.dumps(projection, sort_keys=True), _now(), run_id),
            )
            self._connection.commit()

    def fail(self, run_id: str, error: str) -> None:
        with self._lock:
            self._connection.execute(
                "UPDATE runs SET status = 'failed', error = ?, completed_at = ? WHERE run_id = ?",
                (error[:512], _now(), run_id),
            )
            self._connection.commit()

    def latest_envelope_hash(self) -> str:
        with self._lock:
            row = self._connection.execute(
                "SELECT envelope_json FROM runs WHERE envelope_json IS NOT NULL ORDER BY completed_at DESC, rowid DESC LIMIT 1"
            ).fetchone()
        if row is None:
            return "NONE"
        return json.loads(row["envelope_json"])["envelope_hash"]

    def get(self, run_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._connection.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            raise RunNotFound(run_id)
        record = dict(row)
        for field in ("request_json", "envelope_json", "projection_json"):
            record[field.removesuffix("_json")] = json.loads(record.pop(field)) if record[field] else None
        return record

    def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self._lock:
            rows = self._connection.execute(
                "SELECT run_id, status, engine, error, created_at, completed_at FROM runs ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]
