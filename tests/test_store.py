from __future__ import annotations

import sqlite3
import stat
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

import pytest

from thysia_diakonos.store import InsufficientCredits, LegacyPaymentReview, RunNotFound, RunStore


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
        assert store.grant_payment("evt_1", "pi_1", "alpha", 4, session_id="cs_1", session_created=1) == 7
        assert store.grant_payment("evt_1", "pi_1", "alpha", 4, session_id="cs_1", session_created=1) is None
    finally:
        store.close()


def test_empty_store_has_no_chain(tmp_path) -> None:
    store = RunStore(tmp_path / "runs.db")
    try:
        assert store.latest_envelope_hash() == "NONE"
    finally:
        store.close()


@pytest.fixture
def store(tmp_path):
    db = RunStore(tmp_path / "runs.db")
    try:
        yield db
    finally:
        db.close()


@pytest.mark.parametrize("reference", [{}, [], 3, "", "\ud800", "x" * 257])
def test_invalid_reference_cannot_leave_a_pending_balance(store, reference) -> None:
    with pytest.raises(ValueError):
        store.grant("alpha", 1000, "admin", reference)
    assert store.grant("alpha", 2, "admin", "valid") == 2
    with pytest.raises(ValueError):
        store.spend("alpha", 1, "inspection", reference)
    assert store.balance("alpha") == 2
    assert [entry["delta"] for entry in store.ledger("alpha")] == [2]


def test_failed_ledger_insert_rolls_back_payment_and_allows_retry(store) -> None:
    store._connection.execute(
        "CREATE TRIGGER reject_insert BEFORE INSERT ON credit_ledger BEGIN SELECT RAISE(ABORT, 'busy'); END"
    )
    with pytest.raises(sqlite3.IntegrityError):
        store.grant_payment("evt_1", "pi_1", "alpha", 25, session_id="cs_1", session_created=1)
    store._connection.execute("DROP TRIGGER reject_insert")
    assert store.balance("alpha") == 0
    assert store.grant_payment("evt_1", "pi_1", "alpha", 25, session_id="cs_1", session_created=1) == 25
    assert store.grant_payment("evt_1", "pi_2", "alpha", 25, session_id="cs_2", session_created=1) is None
    assert store.grant_payment("evt_2", "pi_1", "beta", 25, session_id="cs_2", session_created=1) is None
    assert store.grant_payment("evt_2", "pi_2", "beta", 25, session_id="cs_1", session_created=1) is None
    assert store.balance("beta") == 0
    assert len(store.ledger("alpha")) == 1


def test_simultaneous_events_cannot_double_credit(store) -> None:
    second = RunStore(store.path)
    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            balances = list(pool.map(
                lambda i: (store if i % 2 else second).grant_payment(f"evt_{i}", "pi_42", "alpha", 25, session_id="cs_1", session_created=1), range(16)
            ))
        assert balances.count(25) == 1
        assert balances.count(None) == 15
        assert store.balance("alpha") == 25
        assert len(second.ledger("alpha")) == 1
    finally:
        second.close()


def test_old_event_replay_does_not_grant_and_binds_payment(tmp_path) -> None:
    path = tmp_path / "legacy.db"
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE billing_events (event_id TEXT PRIMARY KEY, created_at TEXT NOT NULL);
        INSERT INTO billing_events VALUES ('evt_old', 'yesterday');
    """)
    db.close()
    path.chmod(0o644)
    store = RunStore(path)
    try:
        assert store.grant_payment("evt_old", "pi_old", "alpha", 25, session_id="cs_1", session_created=1) is None
        assert store.grant_payment("evt_new", "pi_old", "alpha", 25, session_id="cs_1", session_created=1) is None
        assert store.balance("alpha") == 0
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    finally:
        store.close()


def test_database_and_wal_are_private(store, tmp_path) -> None:
    store.grant("alpha", 1, "test")
    for name in ("runs.db", "runs.db-wal", "runs.db-shm"):
        assert stat.S_IMODE((tmp_path / name).stat().st_mode) == 0o600


def test_create_failure_rolls_back_debit_and_entry(store) -> None:
    store.grant("alpha", 3, "test")
    store.create_run("same", {}, "fixture", "alpha", cost=1)
    with pytest.raises(sqlite3.IntegrityError):
        store.create_run("same", {}, "fixture", "alpha", cost=1)
    assert store.balance("alpha") == 2
    assert [entry["delta"] for entry in store.ledger("alpha")] == [-1, 3]


def test_refund_and_failure_are_one_transaction(store) -> None:
    store.grant("alpha", 3, "test")
    store.create_run("job", {}, "fixture", "alpha", cost=2)
    store._connection.execute(
        "CREATE TRIGGER reject_insert BEFORE INSERT ON credit_ledger BEGIN SELECT RAISE(ABORT, 'busy'); END"
    )
    with pytest.raises(sqlite3.IntegrityError):
        store.fail("job", "ENGINE_FAILURE")
    assert store.get("job")["status"] == "queued"
    assert store.balance("alpha") == 1
    store._connection.execute("DROP TRIGGER reject_insert")
    store.fail("job", "ENGINE_FAILURE")
    store.fail("job", "ENGINE_FAILURE")
    assert store.get("job")["status"] == "failed"
    assert store.balance("alpha") == 3
    assert [entry["delta"] for entry in store.ledger("alpha")] == [2, -2, 3]


def test_out_of_order_completion_still_advances_chain(store, monkeypatch) -> None:
    monkeypatch.setattr("thysia_diakonos.store._now", lambda: "2026-01-01T11:00:00Z")
    for job in ("first", "second"):
        store.create_run(job, {}, "fixture")
    for job, digest in (("second", "a"), ("first", "b")):
        store.complete(job, {"envelope_hash": digest * 64}, {"verdict": "INCONCLUSIVE"})
        assert store.latest_envelope_hash() == digest * 64


def test_preexisting_errors_are_redacted(store) -> None:
    store.create_run("job", {}, "fixture")
    with store._connection as db:
        db.execute("UPDATE runs SET error = 'ENGINE_UNAVAILABLE: /private/path'")
    assert store.get("job")["error"] == "ENGINE_UNAVAILABLE"
    assert store.list_runs()[0]["error"] == "ENGINE_UNAVAILABLE"


def test_failure_event_refunded_even_when_a_violation_is_observed(store) -> None:
    store.grant("alpha", 1, "test")
    store.create_run("job", {}, "fixture", "alpha", cost=1)
    store.complete(
        "job", {"envelope_hash": "a" * 64, "events": [{"code": "RUN_FAILED"}]},
        {"verdict": "VIOLATION_OBSERVED"},
    )
    assert store.get("job")["status"] == "completed"
    assert store.balance("alpha") == 1


def test_old_stripe_grants_hold_only_ambiguous_sessions_without_consuming_event(store, monkeypatch):
    monkeypatch.setattr("thysia_diakonos.store._now", lambda: "2026-01-01T11:00:00Z")
    timestamp = int(datetime(2026, 1, 1, 11, tzinfo=timezone.utc).timestamp())
    store.grant("alpha", 25, "stripe", "evt_old")
    with store._connection as db:
        db.execute("INSERT INTO billing_events (event_id, created_at) VALUES ('evt_old', '2026-01-01T11:00:00Z')")
    for created in (timestamp - 1, timestamp + 300):
        with pytest.raises(LegacyPaymentReview):
            store.grant_payment("evt_new", "pi_new", "beta", 25, session_id="cs_new", session_created=created)
    assert store.balance("beta") == 0 and not store.ledger("beta")
    assert store.grant_payment(
        "evt_new", "pi_new", "beta", 25, session_id="cs_new", session_created=timestamp + 301,
    ) == 25
    assert store.grant_payment(
        "evt_old", "pi_old", "alpha", 25, session_id="cs_old", session_created=timestamp - 1,
    ) is None
    assert store.grant_payment(
        "evt_late", "pi_old", "alpha", 25, session_id="cs_old", session_created=timestamp - 1,
    ) is None
    assert store.balance("alpha") == 25


def test_non_stripe_and_linked_grants_allow_later_notifications_for_earlier_sessions(store):
    store.grant("alpha", 10, "admin", "ref")
    assert store.grant_payment("evt_1", "pi_1", "alpha", 25, session_id="cs_1", session_created=100) == 35
    assert store.grant_payment("evt_2", "pi_2", "alpha", 25, session_id="cs_2", session_created=1) == 60
