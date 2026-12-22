from __future__ import annotations

import pytest

from thysia_diakonos.store import InsufficientCredits, RunNotFound, RunStore


def test_store_lifecycle(tmp_path) -> None:
    store = RunStore(tmp_path / "runs.db")
    try:
        store.create_run("run_" + "a" * 16, {"policy": "observe"}, "fixture")
        record = store.get("run_" + "a" * 16)
        assert record["status"] == "queued"
        assert record["request"] == {"policy": "observe"}

        store.set_status("run_" + "a" * 16, "running")
        assert store.get("run_" + "a" * 16)["status"] == "running"

        store.complete("run_" + "a" * 16, {"envelope_hash": "f" * 64}, {"verdict": "RUN_FAILED"})
        record = store.get("run_" + "a" * 16)
        assert record["status"] == "completed"
        assert record["projection"] == {"verdict": "RUN_FAILED"}
        assert store.latest_envelope_hash() == "f" * 64

        store.create_run("run_" + "b" * 16, {}, "fixture")
        store.fail("run_" + "b" * 16, "ENGINE_UNAVAILABLE: nope")
        assert store.get("run_" + "b" * 16)["status"] == "failed"

        listed = store.list_runs()
        assert {item["run_id"] for item in listed} == {"run_" + "a" * 16, "run_" + "b" * 16}
        assert store.latest_envelope_hash() == "f" * 64

        with pytest.raises(RunNotFound):
            store.get("run_" + "c" * 16)
    finally:
        store.close()


def test_credit_ledger(tmp_path) -> None:
    store = RunStore(tmp_path / "runs.db")
    try:
        assert store.balance("alpha") == 0
        assert store.grant("alpha", 5, "test") == 5
        assert store.spend("alpha", 2, "inspection") == 3
        with pytest.raises(InsufficientCredits):
            store.spend("alpha", 4, "inspection")
        assert store.balance("alpha") == 3
        assert [entry["delta"] for entry in store.ledger("alpha")] == [-2, 5]
        assert store.record_billing_event("evt_1") is True
        assert store.record_billing_event("evt_1") is False
    finally:
        store.close()


def test_empty_store_has_no_chain(tmp_path) -> None:
    store = RunStore(tmp_path / "runs.db")
    try:
        assert store.latest_envelope_hash() == "NONE"
    finally:
        store.close()
