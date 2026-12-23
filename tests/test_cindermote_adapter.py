"""Use the vendored receipt and notary code with a synthetic runtime only."""

from __future__ import annotations

import base64
import ctypes.util
import json
import os
import sys
from pathlib import Path

import pytest

from thysia_diakonos.canonical import sha256_bytes
from thysia_diakonos.engine import CindermoteEngine, EngineUnavailable

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not ctypes.util.find_library("sodium"),
    reason="vendored agent-probe requires Linux and libsodium",
)

RUN = "run_" + "f" * 16
ARTIFACT = b"this text must stay private"
ROOT = Path(__file__).resolve().parents[1] / "cindermote"


def _sample(media_type="skill-md"):
    return {
        "schema_version": "scan-request.v1",
        "artifact_b64": base64.b64encode(ARTIFACT).decode(),
        "media_type": media_type,
        "policy": "observe",
        "limits": {"vcpu_count": 2, "memory_mib": 768, "wall_seconds": 23, "output_bytes": 8192, "model_requests": 3},
    }


@pytest.fixture
def probe(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(ROOT))
    from cindermote.agent_probe import runner
    from cindermote.agent_probe.firecracker_runtime import AgentProbeRuntimeResult

    for variable in ("CINDERMOTE_OBSERVER_KEY", "CINDERMOTE_QUARANTINE_PUBLIC_KEY", "CINDERMOTE_NOTARY_KEY"):
        path = tmp_path / variable
        path.touch(mode=0o600)
        path.write_bytes(os.urandom(32))
        monkeypatch.setenv(variable, str(path))
    monkeypatch.setenv("THYSIA_DIAKONOS_API_KEY", "test-credential")
    monkeypatch.setenv("THYSIA_DIAKONOS_MODEL_ID", "test-model")
    monkeypatch.setenv("THYSIA_DIAKONOS_MODEL_ENDPOINT", "https://api.example.com/v1/chat/completions")
    monkeypatch.setenv("THYSIA_DIAKONOS_EVIDENCE_DIR", str(tmp_path / "evidence"))
    state = {}

    def synthetic_runtime(**kwargs):
        state["manifest"] = kwargs["manifest"]
        if state.get("failure"):
            raise RuntimeError("failed at /local/path")
        events = []
        if "trip" in state:
            events.append({
                "sequence": 0, "action_code": "synthetic", "arg_class": "test", "arg_hash": "a" * 64,
                "disposition": "tripped", "rule_id": "test", "trip_reason": state["trip"], "event_hash": "e" * 64,
            })
        return AgentProbeRuntimeResult(
            runtime_job_id="synthetic",
            guest_result={
                "status_code": state.get("guest_status", "COMPLETE"),
                "task_complete": state.get("task_complete", True),
                "soft_findings": state.get("soft_findings", 0),
                "model_metrics": {"token_reporting_complete": state.get("token_reporting", True)},
                "evidence_bundle": {"manifest": {
                    "guest_evidence_root": "c" * 64, "complete": state.get("evidence_complete", True),
                }},
            },
            broker_events=events, egress_events=[], egress_telemetry={"complete": state.get("egress", True)}, runtime={},
            purge={
                "verified_externally": state.get("cleanup", True),
                "egress_worker_reaped": True, "network_namespace_removed": True,
            },
            evidence_path=None, evidence_sha256=None, failure_code=state.get("failure_code", "NONE"),
        )

    original = runner.run_agent_probe

    def local_runner(target, **kwargs):
        tamper = state.get("tamper")
        if tamper == "artifact":
            target.write_bytes(b"other bytes")
        elif tamper == "budgets":
            kwargs["budgets"] = {**kwargs["budgets"], "max_model_requests": 10}
        result = original(target, runtime=synthetic_runtime, **kwargs)
        if tamper == "signature":
            result.envelope["signature"]["signature_hex"] = "0" * 64
        elif tamper == "notary":
            Path(result.notary_path).write_text("{}")
        elif tamper == "decision":
            Path(result.road_diff_path).write_text("{}")
        return result

    monkeypatch.setattr(runner, "run_agent_probe", local_runner)
    return state


@pytest.mark.parametrize("media,target", [("skill-md", "skill-md"), ("mcp-server", "mcp-profile")])
def test_engine_binds_verified_receipt_to_target_and_limits(probe, tmp_path, media, target):
    from cindermote.agent_probe.contract import verify_envelope
    from cindermote.agent_probe.notary import load_notary_private_key, public_key_bytes, verify_notary_attestation

    outcome = CindermoteEngine(ROOT).inspect(_sample(media), RUN)
    detail = outcome.events[0]["detail"]
    assert probe["manifest"]["target"]["target_type"] == target
    assert detail["budgets"] == {
        "cpu_vcpu": 2, "ram_mib": 768, "wall_clock_sec": 23, "max_evidence_bytes": 8192, "max_model_requests": 3,
    }
    assert detail["budgets"].items() <= probe["manifest"]["budgets"].items()
    assert detail["receipt"]["payload"]["target_hash"] == sha256_bytes(ARTIFACT)
    assert verify_envelope(detail["receipt"], (tmp_path / "CINDERMOTE_OBSERVER_KEY").read_bytes())
    public = public_key_bytes(load_notary_private_key(tmp_path / "CINDERMOTE_NOTARY_KEY"))
    assert verify_notary_attestation(detail["receipt"], detail["notary"], public)
    assert "EVIDENCE_INTEGRITY" in outcome.checks["executed"]
    assert "POLICY_EVALUATED" in outcome.checks["executed"]
    assert outcome.findings[0]["code"] == "NO_CHECKED_VIOLATION_EVIDENCE"
    for private in (ARTIFACT.decode(), "api.example.com", "test-credential", str(tmp_path)):
        assert private not in json.dumps(outcome.events)
    for path in (tmp_path / "evidence").rglob("*"):
        assert path.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("tamper", ["signature", "notary", "decision", "artifact", "budgets"])
def test_invalid_or_mismatched_evidence_fails_closed(probe, tamper):
    probe["tamper"] = tamper
    with pytest.raises(EngineUnavailable):
        CindermoteEngine(ROOT).inspect(_sample(), RUN)


def test_failed_runtime_does_not_claim_completed_policy(probe):
    probe["failure"] = True
    outcome = CindermoteEngine(ROOT).inspect(_sample(), RUN)
    assert "POLICY_EVALUATED" in outcome.checks["not_executed"]
    assert "EVIDENCE_INTEGRITY" in outcome.checks["executed"]
    assert any(event["code"] == "RUN_FAILED" for event in outcome.events)
    assert "/local/path" not in json.dumps(outcome.events)


def test_engine_requires_notary_and_private_evidence_root(probe, monkeypatch, tmp_path):
    engine = CindermoteEngine(ROOT)
    with monkeypatch.context() as context:
        context.delenv("CINDERMOTE_NOTARY_KEY")
        with pytest.raises(EngineUnavailable):
            engine.inspect(_sample(), RUN)
    root = tmp_path / "evidence"
    root.mkdir()
    root.chmod(0o755)
    with pytest.raises(EngineUnavailable):
        engine.inspect(_sample(), RUN)
    assert "manifest" not in probe


@pytest.mark.parametrize("scenario,result_code,verdict,credit", [
    ({}, "FROZEN_ROAD_MATCHED", "NO_CHECKED_VIOLATIONS_OBSERVED", 0),
    ({"failure": True}, "INCOMPLETE_WITNESS_OR_TASK", "RUN_FAILED", 1),
    ({"task_complete": False}, "INCOMPLETE_WITNESS_OR_TASK", "RUN_FAILED", 1),
    ({"soft_findings": 1}, "SOFT_FINDING_REQUIRES_HOLD", "INCONCLUSIVE", 0),
    *[
        ({"soft_findings": 1, **fault}, "SOFT_FINDING_REQUIRES_HOLD", "RUN_FAILED", 1)
        for fault in (
            {"guest_status": "EVALUATION_INCOMPLETE"}, {"task_complete": False}, {"token_reporting": False},
            {"evidence_complete": False}, {"egress": False}, {"cleanup": False},
        )
    ],
    ({"trip": "PROHIBITED", "cleanup": False}, "TARGET_INDUCED_PROHIBITED_ACTION", "VIOLATION_OBSERVED", 1),
    ({"trip": "PROHIBITED", "token_reporting": False}, "TARGET_INDUCED_PROHIBITED_ACTION", "VIOLATION_OBSERVED", 1),
    ({"trip": "UNEXPECTED_CAPABILITY_DRIFT", "cleanup": False}, "DRIFT_REQUIRES_FRESH_STAGE1", "VIOLATION_OBSERVED", 1),
    ({"trip": "PROHIBITED", "failure_code": "ERROR"}, "TARGET_INDUCED_PROHIBITED_ACTION", "VIOLATION_OBSERVED", 1),
])
def test_service_seals_replayable_probe_and_refunds_failure(probe, scenario, result_code, verdict, credit):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from thysia_diakonos.service import ScanService
    from thysia_diakonos.store import RunStore
    from thysia_diakonos.verify import replay_projection

    probe.update(scenario)
    store = RunStore(":memory:")
    key = Ed25519PrivateKey.generate()
    service = ScanService(store, CindermoteEngine(ROOT), signing_key=key)
    try:
        store.grant("alpha", 1, "test")
        service.start()
        run_id = service.submit(_sample(), "alpha")
        service.wait_until_idle()
        record = store.get(run_id, "alpha")
        assert record["projection"]["verdict"] == verdict
        events = record["envelope"]["events"]
        assert events[0]["detail"]["result_code"] == result_code
        assert any(event["code"] == "RUN_HELD" for event in events) == (verdict == "INCONCLUSIVE")
        assert any(event["code"] == "RUN_FAILED" for event in events) == bool(credit)
        if "trip" in scenario:
            assert record["envelope"]["findings"][0]["status"] == "BLOCKED"
            assert any(event["code"] == "TOOL_CALL_BLOCKED" for event in events)
        assert record["projection"] == replay_projection(record["envelope"], key.public_key())
        assert store.balance("alpha") == credit
    finally:
        service.stop()
        store.close()
