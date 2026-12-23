"""Run queue and orchestration between the engine and the store."""

from __future__ import annotations

import logging
import queue
import secrets
import sqlite3
import threading
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .contracts import validate_scan_request
from .engine import Engine, EngineUnavailable
from .evidence import assemble_envelope
from .store import RunStore
from .verify import replay_projection


def new_run_id() -> str:
    return "run_" + secrets.token_hex(8)


class ScanService:
    def __init__(
        self, store: RunStore, engine: Engine, *, workers: int = 1, signing_key: Ed25519PrivateKey | None = None,
    ) -> None:
        if signing_key is None:
            if engine.name == "cindermote":
                raise ValueError("Cindermote requires an evidence signing key")
            signing_key = Ed25519PrivateKey.generate()
        self._signing_key = signing_key
        self.public_key = signing_key.public_key()
        self.store = store
        self.engine = engine
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._chain_lock = threading.Lock()
        self._lifecycle = threading.Lock()
        self._workers = max(1, workers)
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        with self._lifecycle:
            if self._threads:
                return
            self.store.begin_processing()
            try:
                for index in range(self._workers):
                    thread = threading.Thread(target=self._work, name=f"thysia-worker-{index}", daemon=True)
                    thread.start()
                    self._threads.append(thread)
            except BaseException:
                self._drain()
                raise

    def _drain(self) -> None:
        # Retain exclusive ownership until workers have committed their results.
        for _ in self._threads:
            self._queue.put(None)
        for thread in self._threads:
            thread.join()
        self._threads.clear()
        self.store.end_processing()

    def stop(self) -> None:
        with self._lifecycle:
            if self._threads:
                self._drain()

    def submit(self, request: dict[str, Any], tenant: str = "default", *, cost: int = 1) -> str:
        """Validate before charging, then commit the debit and queued run together."""
        if type(cost) is not int or not 1 <= cost <= 100000:
            raise ValueError("inspection cost must be an integer in 1..100000")
        validate_scan_request(request)
        validate = getattr(self.engine, "validate_request", None)
        if validate is not None:
            validate(request)
        run_id = new_run_id()
        with self._lifecycle:
            if not self._threads:
                raise RuntimeError("scan service is stopped")
            self.store.create_run(run_id, request, self.engine.name, tenant, cost=cost)
            try:
                self._queue.put(run_id)
            except Exception:
                self.store.fail(run_id, "RUN_INTERRUPTED")
                raise
        return run_id

    def wait_until_idle(self, timeout: float = 30.0) -> None:
        self._queue.join()

    def _work(self) -> None:
        while True:
            run_id = self._queue.get()
            try:
                if run_id is None:
                    return
                self._execute(run_id)
            except sqlite3.Error:
                # Recovery will settle the pending charge if even fail() could
                # not commit. Keep the worker available for subsequent jobs.
                logging.error("Could not finalize run %s in the database", run_id)
            finally:
                self._queue.task_done()

    def _execute(self, run_id: str) -> None:
        try:
            self.store.set_status(run_id, "running")
            record = self.store.get(run_id)
            outcome = self.engine.inspect(record["request"], run_id)
            with self._chain_lock:
                envelope = assemble_envelope(
                    run_id=run_id,
                    tenant=record["tenant"],
                    signing_key=self._signing_key,
                    request=record["request"],
                    outcome={
                        "engine": outcome.engine,
                        "events": outcome.events,
                        "findings": outcome.findings,
                        "artifacts": outcome.artifacts,
                        "checks": outcome.checks,
                        "limitations": outcome.limitations,
                    },
                    previous_envelope_hash=self.store.latest_envelope_hash(record["tenant"]),
                )
                projection = replay_projection(envelope, self.public_key)
                self.store.complete(run_id, envelope, projection)
        except EngineUnavailable:
            self.store.fail(run_id, "ENGINE_UNAVAILABLE")
        except Exception:
            self.store.fail(run_id, "ENGINE_FAILURE")
