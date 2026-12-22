"""Run queue and orchestration between the engine and the store."""

from __future__ import annotations

import queue
import secrets
import threading
from typing import Any

from .engine import Engine, EngineUnavailable
from .evidence import assemble_envelope
from .projection import project_trusted_result
from .store import RunStore


def new_run_id() -> str:
    return "run_" + secrets.token_hex(8)


class ScanService:
    def __init__(self, store: RunStore, engine: Engine, *, workers: int = 1) -> None:
        self.store = store
        self.engine = engine
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._chain_lock = threading.Lock()
        self._threads = [
            threading.Thread(target=self._work, name=f"thysia-worker-{index}", daemon=True)
            for index in range(max(1, workers))
        ]
        self._started = False

    def start(self) -> None:
        if self._started:
            return
        self._started = True
        for thread in self._threads:
            thread.start()

    def stop(self) -> None:
        if not self._started:
            return
        for _ in self._threads:
            self._queue.put(None)
        for thread in self._threads:
            thread.join(timeout=5)
        self._started = False

    def submit(self, request: dict[str, Any], tenant: str = "default", *, cost: int = 1) -> str:
        """Charge the tenant for one run and enqueue it.

        The charge is atomic: a run without credits is refused, and a failed
        insert refunds the charge.
        """

        run_id = new_run_id()
        self.store.spend(tenant, cost, "inspection", run_id)
        try:
            self.store.create_run(run_id, request, self.engine.name, tenant)
        except Exception:
            self.store.grant(tenant, cost, "refund", run_id)
            raise
        self._queue.put(run_id)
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
            finally:
                self._queue.task_done()

    def _execute(self, run_id: str) -> None:
        self.store.set_status(run_id, "running")
        record = self.store.get(run_id)
        try:
            outcome = self.engine.inspect(record["request"], run_id)
            with self._chain_lock:
                envelope = assemble_envelope(
                    run_id=run_id,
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
                projection = project_trusted_result(envelope, teardown_verified=outcome.teardown_verified)
                self.store.complete(run_id, envelope, projection)
        except EngineUnavailable as exc:
            self.store.fail(run_id, f"ENGINE_UNAVAILABLE: {exc}")
        except Exception as exc:  # noqa: BLE001 - a failed run is a recorded outcome
            self.store.fail(run_id, f"ENGINE_FAILURE: {type(exc).__name__}")
