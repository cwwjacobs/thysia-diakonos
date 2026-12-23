from __future__ import annotations

import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from thysia_diakonos.contracts import ContractViolation
from thysia_diakonos.engine import CindermoteEngine, EngineUnavailable, FixtureEngine
from thysia_diakonos.events import EventLog
from thysia_diakonos.service import ScanService
from thysia_diakonos.store import RunStore


def scan_request():
    return {
        "schema_version": "scan-request.v1",
        "artifact_b64": "dGVzdA==",
        "media_type": "skill-md",
        "policy": "observe",
        "limits": {"vcpu_count": 1, "memory_mib": 512, "wall_seconds": 30, "output_bytes": 65536, "model_requests": 2},
    }


@pytest.fixture
def store(tmp_path):
    db = RunStore(tmp_path / "runs.db")
    db.grant("alpha", 10, "seed")
    try:
        yield db
    finally:
        db.close()


def test_live_engine_requires_explicit_signing_identity(store):
    with pytest.raises(ValueError, match="signing key"):
        ScanService(store, CindermoteEngine())
    key = Ed25519PrivateKey.generate()
    service = ScanService(store, CindermoteEngine(), signing_key=key)
    assert service.public_key == key.public_key()


def test_scan_validation_before_debit(store):
    service = ScanService(store, FixtureEngine())
    service.start()
    try:
        for invalid in ({}, dict(scan_request(), media_type="package")):
            with pytest.raises(ContractViolation):
                service.submit(invalid, "alpha")
        for cost in (None, 0, -1, True, "1", 100001):
            with pytest.raises(ValueError):
                service.submit(scan_request(), "alpha", cost=cost)
        assert store.list_runs() == []
        assert store.balance("alpha") == 10
        assert len(store.ledger("alpha")) == 1
    finally:
        service.stop()


@pytest.mark.parametrize(
    "exception,code", [(EngineUnavailable, "ENGINE_UNAVAILABLE"), (RuntimeError, "ENGINE_FAILURE")],
)
def test_failed_scan_refunds_exact_debit_without_leaking_details(store, exception, code):
    class Broken(FixtureEngine):
        def inspect(self, request, run_id):
            raise exception("cannot inspect /home/user/private/engine")

    service = ScanService(store, Broken())
    service.start()
    try:
        run_id = service.submit(scan_request(), "alpha", cost=3)
        service.wait_until_idle()
        record = store.get(run_id)
        assert record["status"] == "failed"
        assert record["error"] == store.list_runs()[0]["error"] == code
        assert store.balance("alpha") == 10
        assert [(x["delta"], x["reason"], x["reference"]) for x in store.ledger("alpha")][:2] == [
            (3, "refund", run_id), (-3, "inspection", run_id),
        ]
    finally:
        service.stop()


def test_sealed_failed_verdict_preserves_evidence_and_refunds(store):
    class Failed(FixtureEngine):
        def inspect(self, request, run_id):
            outcome = super().inspect(request, run_id)
            log = EventLog(run_id)
            log.append("RUN_FAILED", "HOST_ENFORCED", "RUNTIME", "FAIL_CLOSED", {})
            outcome.events[:] = log.events
            outcome.findings.clear()
            return outcome

    service = ScanService(store, Failed())
    service.start()
    try:
        run_id = service.submit(scan_request(), "alpha")
        service.wait_until_idle()
        record = store.get(run_id)
        assert record["status"] == "completed"
        assert record["projection"]["verdict"] == "RUN_FAILED"
        assert record["envelope"]["envelope_hash"] == store.latest_envelope_hash("alpha")
        assert store.balance("alpha") == 10
        assert store.ledger("alpha")[0]["reason"] == "refund"
    finally:
        service.stop()


def test_restart_refunds_only_abandoned_charges_without_rerunning(tmp_path):
    path = tmp_path / "runs.db"
    original = RunStore(path)
    try:
        original.grant("alpha", 10, "seed")
        original.create_run("job1", scan_request(), "fixture", "alpha", cost=2)
        original.create_run("job2", scan_request(), "fixture", "alpha", cost=3)
        original.set_status("job2", "running")
        original.create_run("uncharged", scan_request(), "fixture", "alpha")
        assert original.balance("alpha") == 5
    finally:
        original.close()

    for _ in range(2):
        reopened = RunStore(path)
        service = ScanService(reopened, FixtureEngine())
        service.start()
        try:
            service.wait_until_idle()
            assert len(reopened.list_runs()) == 3
            for record in reopened.list_runs():
                assert (record["status"], record["error"]) == ("failed", "RUN_INTERRUPTED")
            assert reopened.balance("alpha") == 10
            refunds = [(x["reference"], x["delta"]) for x in reopened.ledger("alpha") if x["reason"] == "refund"]
            assert sorted(refunds) == [("job1", 2), ("job2", 3)]
        finally:
            service.stop()
            reopened.close()


def test_second_service_cannot_recover_active_jobs(store):
    entered, proceed = threading.Event(), threading.Event()

    class Waiting(FixtureEngine):
        def inspect(self, request, run_id):
            entered.set()
            assert proceed.wait(5)
            return super().inspect(request, run_id)

    second_store = RunStore(store.path)
    first = ScanService(store, Waiting())
    second = ScanService(second_store, FixtureEngine())
    first.start()
    try:
        run_id = first.submit(scan_request(), "alpha")
        assert entered.wait(5)
        with pytest.raises(ValueError, match="exclusively"):
            second.start()
        assert store.get(run_id)["status"] == "running"
        assert store.balance("alpha") == 9
    finally:
        proceed.set()
        first.stop()
        second.stop()
        second_store.close()
    assert store.get(run_id)["status"] == "completed"
    assert store.balance("alpha") == 9
