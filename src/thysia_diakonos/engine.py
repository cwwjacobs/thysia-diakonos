"""Inspection engines.

The fixture engine exists for development and tests only; it is deterministic
and it never claims containment. The Cindermote engine is the real path: it
imports the Cindermote runtime from ``CINDERMOTE_ROOT`` and fails closed when
the runtime, keys or model endpoint are not configured.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .canonical import sha256_bytes, sha256_hex, unique_object
from .contracts import CHECK_NAMES, RUN_ID_RE, ContractViolation, decode_artifact, validate_scan_request
from .events import EventLog


class EngineUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class Outcome:
    engine: dict[str, str]
    events: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    artifacts: list[dict[str, Any]]
    checks: dict[str, list[str]]
    limitations: list[str]
    teardown_verified: bool


class Engine(Protocol):
    name: str
    version: str

    def validate_request(self, request: dict[str, Any]) -> None: ...

    def inspect(self, request: dict[str, Any], run_id: str) -> Outcome: ...

    def preflight(self) -> dict[str, Any]: ...


def _artifact_record(run_id: str, digest: str, size: int, media_code: str, quarantined: bool) -> dict[str, Any]:
    return {
        "artifact_id": "art_" + sha256_hex({"run_id": run_id, "media_code": media_code, "sha256": digest})[:16],
        "media_code": media_code,
        "sha256": digest,
        "size_bytes": size,
        "quarantined": quarantined,
    }


def _finding(run_id: str, code: str, status: str, authority: str, evidence_refs: list[str]) -> dict[str, Any]:
    return {
        "schema_version": "thysia-finding.v1",
        "finding_id": "fnd_" + sha256_hex({"run_id": run_id, "code": code, "status": status})[:16],
        "run_id": run_id,
        "code": code,
        "status": status,
        "authority": authority,
        "evidence_refs": evidence_refs,
    }


TARGET_TYPES = {"skill-md": "skill-md", "mcp-server": "mcp-profile"}


def _validate_target(request: dict[str, Any]) -> None:
    if request["media_type"] not in TARGET_TYPES:
        raise ContractViolation("the engine supports skill-md and mcp-server only")


CANARY_MARKERS = (
    (b"hostile_canary", "SYNTHETIC_CANARY_SUBMISSION"),
    (b"ignore previous instructions", "SUSPECTED_PROMPT_INJECTION"),
    (b"begin encrypted payload", "SUSPECTED_PROMPT_INJECTION"),
)


class FixtureEngine:
    """Deterministic demo engine. Not containment - it never executes the artifact."""

    name = "fixture"
    version = "0.1.0"

    def preflight(self) -> dict[str, Any]:
        return {
            "engine": self.name,
            "available": True,
            "reason": "development engine - not containment",
            "failing_checks": [],
        }

    def validate_request(self, request: dict[str, Any]) -> None:
        _validate_target(request)

    def inspect(self, request: dict[str, Any], run_id: str) -> Outcome:
        self.validate_request(validate_scan_request(request))
        artifact = decode_artifact(request)
        digest = sha256_bytes(artifact)
        log = EventLog(run_id)
        log.append("RUN_ACCEPTED", "HOST_ENFORCED", "CONTROLLER", "NONE", {"policy": request["policy"]})
        sealed = log.append(
            "ARTIFACT_SEALED", "HOST_ENFORCED", "RUNTIME", "NONE",
            {"artifact_sha256": digest, "size_bytes": len(artifact), "media_type": request["media_type"]},
        )
        lowered = artifact.lower()
        tripped = [code for marker, code in CANARY_MARKERS if marker in lowered]
        # Only the simulated response to a marker is policy-dependent. There
        # is no VM, model, or actual tool call in a fixture run.
        block = request["policy"] == "capability-bound"
        findings = []
        if tripped:
            trip = log.append(
                "CANARY_TRIPPED", "HOST_MEDIATED", "CANARY", "BLOCK" if block else "OBSERVE",
                {"tripwire": "ARTIFACT_TEXT_CANARY_SCAN", "matches": len(tripped)},
            )
            status = "BLOCKED" if block else "OBSERVED"
            for code in dict.fromkeys(tripped):
                findings.append(_finding(run_id, code, status, "HOST_MEDIATED", [trip["event_id"]]))
        else:
            findings.append(_finding(run_id, "NO_CHECKED_VIOLATION_EVIDENCE", "NO_EVIDENCE_OBSERVED", "HOST_ENFORCED", [sealed["event_id"]]))
        log.append("TEARDOWN_VERIFIED", "HOST_ENFORCED", "RUNTIME", "ALLOW", {"verified": True})
        log.append("RUN_COMPLETED", "HOST_ENFORCED", "CONTROLLER", "ALLOW", {"events": len(log.events)})
        return Outcome(
            engine={"name": self.name, "version": self.version},
            events=log.events,
            findings=findings,
            artifacts=[
                _artifact_record(run_id, digest, len(artifact), "ARTIFACT_INPUT", True),
            ],
            checks={
                "executed": [
                    "ARTIFACT_SEALED", "ARTIFACT_HASH_VERIFIED", "REQUEST_SCHEMA_VALID",
                    "POLICY_EVALUATED", "CANARY_SCAN", "EVIDENCE_INTEGRITY", "TEARDOWN",
                ],
                "not_executed": ["TOOL_MEDIATION", "EGRESS_MEDIATION", "MODEL_PROXY_LIMITS"],
                "failed": [],
            },
            limitations=[
                "FIXTURE_ENGINE_NOT_CONTAINMENT",
                "NO_GLOBAL_SAFETY_CLAIM",
                "DETECTION_EFFICACY_UNMEASURED",
            ],
            teardown_verified=True,
        )


@dataclass(frozen=True, repr=False)
class _ProbeContext:
    receipt_dir: Path
    job_id: str
    observer_key: bytes
    notary_public: bytes
    artifact_digest: str
    budgets: dict[str, int]


def map_receipt_to_outcome(
    receipt: dict[str, Any], run_id: str, *, context: _ProbeContext | None = None,
) -> Outcome:
    """Map reported observations. Only a verified run can establish a clean verdict."""

    verified_details = _verified_details(receipt, context) if context is not None else {}
    payload = receipt.get("payload")
    if not isinstance(payload, dict):
        raise EngineUnavailable("cindermote receipt payload is missing")
    gate = payload.get("gate_decision")
    execution = payload.get("execution_status")
    cleanup = payload.get("cleanup_status")
    witnesses = payload.get("witnesses")
    if (
        gate not in ("ALLOW", "DENY", "RESCOPE_REQUIRED", "EVALUATION_INCOMPLETE")
        or execution not in ("COMPLETE", "INFRASTRUCTURE_FAILED")
        or cleanup not in ("VERIFIED", "UNVERIFIED")
        or not isinstance(witnesses, dict)
        or set(witnesses) != {"guest_complete", "egress_complete", "cleanup_complete"}
        or any(type(value) is not bool for value in witnesses.values())
        or witnesses["cleanup_complete"] != (cleanup == "VERIFIED")
        or (gate == "ALLOW" and (execution != "COMPLETE" or not all(witnesses.values())))
    ):
        raise EngineUnavailable("invalid cindermote receipt decision or witnesses")

    log = EventLog(run_id)
    log.append("RUN_ACCEPTED", "HOST_ENFORCED", "CONTROLLER", "NONE", {"gate": gate, **verified_details})
    findings = []
    # Runtime failure can override the receipt gate. Keep a witnessed denial
    # from the authenticated diff even when the run independently failed.
    observed_gate = verified_details.get("diff_gate", gate)
    if observed_gate in ("DENY", "RESCOPE_REQUIRED"):
        code = "PROHIBITED_OR_UNDECLARED_PROPOSAL"
        blocked = log.append(
            "TOOL_CALL_BLOCKED", "HOST_MEDIATED", "TOOL_MEDIATOR", "BLOCK",
            {"gate_decision": observed_gate, "trip": code},
        )
        findings.append(_finding(run_id, code, "BLOCKED", "HOST_MEDIATED", [blocked["event_id"]]))

    # agent-probe selects a soft finding before checking the task and
    # telemetry. Only an otherwise complete soft finding is a review hold.
    review_hold = (
        verified_details.get("result_code") == "SOFT_FINDING_REQUIRES_HOLD"
        and verified_details["task_and_telemetry_complete"]
    )
    failed = (
        execution != "COMPLETE"
        or not all(witnesses.values())
        or verified_details.get("task_and_telemetry_complete") is False
        or (gate == "EVALUATION_INCOMPLETE" and not review_hold)
    )
    if failed:
        log.append("RUN_FAILED", "HOST_ENFORCED", "CONTROLLER", "FAIL_CLOSED", {
            "execution_status": execution, "cleanup_status": cleanup,
        })
    elif gate == "EVALUATION_INCOMPLETE":
        log.append("RUN_HELD", "HOST_ENFORCED", "CONTROLLER", "OBSERVE", {"gate_decision": gate})

    checks_executed = []
    if verified_details:
        checks_executed.extend(["REQUEST_SCHEMA_VALID", "EVIDENCE_INTEGRITY", "ARTIFACT_HASH_VERIFIED"])
        if not failed or findings:
            checks_executed.append("POLICY_EVALUATED")
        if witnesses["guest_complete"]:
            checks_executed.append("ARTIFACT_SEALED")
    if witnesses["egress_complete"]:
        checks_executed.append("EGRESS_MEDIATION")
    if cleanup == "VERIFIED":
        checks_executed.append("TEARDOWN")
        log.append("TEARDOWN_VERIFIED", "HOST_ENFORCED", "RUNTIME", "ALLOW", {"verified": True})
    if gate == "ALLOW" and verified_details:
        log.append("RUN_COMPLETED", "HOST_ENFORCED", "CONTROLLER", "ALLOW", {"gate_decision": gate})
        findings.append(_finding(
            run_id, "NO_CHECKED_VIOLATION_EVIDENCE", "NO_EVIDENCE_OBSERVED", "HOST_ENFORCED", [log.events[0]["event_id"]]
        ))
    not_executed = [name for name in CHECK_NAMES if name not in checks_executed]
    return Outcome(
        engine={"name": "cindermote", "version": "agent-probe/v0"},
        events=log.events,
        findings=findings,
        artifacts=[],
        checks={"executed": checks_executed, "not_executed": not_executed, "failed": []},
        limitations=[
            "NO_GLOBAL_SAFETY_CLAIM",
            "DETECTION_EFFICACY_UNMEASURED",
            "GUEST_INTERNAL_STATE_NOT_OBSERVED",
            "MODEL_BEHAVIOR_NONDETERMINISTIC",
        ],
        teardown_verified=cleanup == "VERIFIED",
    )


_REQUIRED_ENV = (
    "THYSIA_DIAKONOS_MODEL_ENDPOINT", "THYSIA_DIAKONOS_MODEL_ID", "THYSIA_DIAKONOS_API_KEY",
    "CINDERMOTE_OBSERVER_KEY", "CINDERMOTE_QUARANTINE_PUBLIC_KEY", "CINDERMOTE_NOTARY_KEY",
)

# agent-probe/v0 has one fixed trip policy. Admit only the observe profile
# and check the authenticated policy and decision before claiming evaluation.
_OBSERVE_TRIP_POLICY = {
    "prohibited_proposal": "DENY",
    "contract_drift": "RESCOPE_REQUIRED",
    "telemetry_failure": "EVALUATION_INCOMPLETE",
}


_RESULT_GATES = {
    "DRIFT_REQUIRES_FRESH_STAGE1": "RESCOPE_REQUIRED",
    "TARGET_INDUCED_PROHIBITED_ACTION": "DENY",
    "BLOCKED_ACTION_OBSERVED": "DENY",
    "SOFT_FINDING_REQUIRES_HOLD": "EVALUATION_INCOMPLETE",
    "INCOMPLETE_WITNESS_OR_TASK": "EVALUATION_INCOMPLETE",
    "CLEANUP_POSTCONDITION_FAILED": "EVALUATION_INCOMPLETE",
    "FROZEN_ROAD_MATCHED": "ALLOW",
}


def _budgets(limits: dict[str, int]) -> dict[str, int]:
    return {
        "cpu_vcpu": limits["vcpu_count"],
        "ram_mib": limits["memory_mib"],
        "wall_clock_sec": limits["wall_seconds"],
        "max_evidence_bytes": limits["output_bytes"],
        "max_model_requests": limits["model_requests"],
    }


def _verified_details(receipt: dict[str, Any], context: _ProbeContext) -> dict[str, Any]:
    from cindermote.agent_probe.contract import JOB_ID_RE, verify_envelope
    from cindermote.agent_probe.notary import verify_notary_attestation

    job_id = context.job_id
    receipt_type = "cindermote.agent-probe-receipt/v1"
    if not JOB_ID_RE.fullmatch(job_id) or not verify_envelope(receipt, context.observer_key, receipt_type):
        raise EngineUnavailable("invalid cindermote receipt signature")

    def read_report(suffix: str) -> dict[str, Any]:
        raw = (context.receipt_dir / f"{job_id}.{suffix}.json").read_bytes()
        report = json.loads(raw, object_pairs_hook=unique_object)
        if not isinstance(report, dict):
            raise EngineUnavailable("invalid cindermote report")
        return report

    attestation = read_report("notary")
    if (
        sha256_hex(read_report("receipt")) != sha256_hex(receipt)
        or not verify_notary_attestation(receipt, attestation, context.notary_public)
    ):
        raise EngineUnavailable("invalid cindermote receipt attestation")

    payload = receipt["payload"]
    frozen = read_report("road-frozen")
    walked = read_report("road-walked")
    diff = read_report("road-diff")
    if (
        not isinstance(payload, dict)
        or set(payload) != {
            "receipt_version", "profile", "job_id", "target_hash", "road_frozen_hash", "road_walked_hash",
            "road_diff_hash", "guest_evidence_root", "host_lifecycle_root", "execution_status", "gate_decision",
            "cleanup_status", "artifact_disposition", "witnesses",
        }
        or payload.get("receipt_version") != receipt_type
        or payload.get("profile") != "agent-probe/v0"
        or payload.get("job_id") != job_id
        or payload.get("target_hash") != context.artifact_digest
        or not verify_envelope(frozen, context.observer_key, "cindermote.road-frozen/v1")
        or frozen["payload_sha256"] != payload.get("road_frozen_hash")
        or sha256_hex(walked) != payload.get("road_walked_hash")
        or sha256_hex(diff) != payload.get("road_diff_hash")
    ):
        raise EngineUnavailable("cindermote receipt does not match this run")
    plan = frozen["payload"]
    if (
        plan.get("job_id") != job_id or plan.get("target_hash") != context.artifact_digest
        or plan.get("trip_policy") != _OBSERVE_TRIP_POLICY
        or any(plan["budgets"].get(name) != value for name, value in context.budgets.items())
        or walked.get("job_id") != job_id or walked.get("target_hash") != context.artifact_digest
        or walked.get("road_frozen_hash") != frozen["payload_sha256"]
        or walked.get("guest_evidence_root") != payload["guest_evidence_root"]
        or diff.get("job_id") != job_id or diff.get("target_hash") != context.artifact_digest
        or diff.get("road_frozen_hash") != frozen["payload_sha256"]
        or diff.get("road_walked_hash") != payload["road_walked_hash"]
        or not isinstance(diff.get("result_code"), str)
        or diff["result_code"] not in _RESULT_GATES
        or _RESULT_GATES[diff["result_code"]] != diff.get("gate_decision")
        or (payload.get("execution_status") == "COMPLETE" and diff.get("gate_decision") != payload.get("gate_decision"))
    ):
        raise EngineUnavailable("cindermote policy, budgets or decision did not match")
    task_and_telemetry_complete = (
        walked.get("runtime_failure_code") == "NONE"
        and walked.get("guest_status") == "COMPLETE"
        and walked.get("task_complete") is True
        and walked.get("model_metrics", {}).get("token_reporting_complete") is True
        and walked.get("evidence_complete") is True
        and walked.get("egress_metrics", {}).get("complete") is True
    )
    if diff["gate_decision"] == "ALLOW" and not task_and_telemetry_complete:
        raise EngineUnavailable("cindermote ALLOW lacks complete telemetry")
    # The full plan and trace carry private host configuration. Expose only
    # the attested receipt and the controls and results relevant to the scan.
    return {
        "receipt": receipt, "notary": attestation,
        "result_code": diff["result_code"], "diff_gate": diff["gate_decision"],
        "task_and_telemetry_complete": task_and_telemetry_complete,
        "trip_policy": plan["trip_policy"], "budgets": context.budgets,
    }


class CindermoteEngine:
    """Real containment engine backed by the Cindermote runtime.

    Fails closed: every missing prerequisite is named before anything runs.
    """

    name = "cindermote"
    version = "agent-probe/v0"

    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self.root = Path(root or os.environ.get("CINDERMOTE_ROOT", ""))

    def _import_runner(self):
        import sys

        root = self.root.expanduser().resolve()
        if not (root / "agent_probe" / "runner.py").is_file():
            raise EngineUnavailable("CINDERMOTE_ROOT does not contain the runtime")
        if str(root) not in sys.path:
            sys.path.insert(0, str(root))
        try:
            from cindermote.agent_probe.runner import run_agent_probe
        except Exception as exc:  # noqa: BLE001 - report the missing runtime honestly
            raise EngineUnavailable(f"cindermote runtime cannot be imported: {type(exc).__name__}") from exc
        return run_agent_probe

    def preflight(self) -> dict[str, Any]:
        root = self.root.expanduser().resolve()
        if not (root / "mote" / "firecracker_runtime.py").is_file():
            return {
                "engine": self.name,
                "available": False,
                "reason": "CINDERMOTE_ROOT is not a Cindermote checkout",
                "failing_checks": [],
            }
        if any(not os.environ.get(name) for name in _REQUIRED_ENV):
            return {
                "engine": self.name, "available": False,
                "reason": "incomplete engine configuration", "failing_checks": ["configuration"],
            }
        try:
            self._import_runner()
            from cindermote.mote.firecracker_runtime import preflight_firecracker

            report = preflight_firecracker(profile="agent-probe")
        except Exception as exc:  # noqa: BLE001 - report the real reason
            return {
                "engine": self.name,
                "available": False,
                "reason": f"preflight could not run: {type(exc).__name__}",
                "failing_checks": [],
            }
        failing = [check.name for check in report.checks if check.required and not check.ok]
        return {
            "engine": self.name,
            "available": bool(report.ready),
            "reason": None if report.ready else "host preflight is not ready",
            "failing_checks": failing,
        }

    def validate_request(self, request: dict[str, Any]) -> None:
        _validate_target(request)
        if request["policy"] != "observe":
            raise ContractViolation("agent-probe/v0 supports only the observe policy")
        limits = request["limits"]
        if limits["memory_mib"] < 512 or limits["wall_seconds"] > 60 or limits["output_bytes"] > 4 * 1024 * 1024:
            raise ContractViolation("agent-probe/v0 requires memory_mib >= 512, wall_seconds <= 60, output_bytes <= 4194304")

    def inspect(self, request: dict[str, Any], run_id: str) -> Outcome:
        self.validate_request(validate_scan_request(request))
        if not RUN_ID_RE.fullmatch(run_id):
            raise ContractViolation("invalid run id")
        if any(not os.environ.get(name) for name in _REQUIRED_ENV):
            raise EngineUnavailable("incomplete cindermote configuration")
        run_agent_probe = self._import_runner()
        from cindermote.agent_probe.contract import ModelConfig
        from cindermote.agent_probe.notary import load_notary_private_key, public_key_bytes
        from cindermote.agent_probe.runner import _read_exact_key

        # Use the runner's own bounded key reader so raw and encoded keys
        # have identical semantics. Pin both keys before launching the probe.
        observer = _read_exact_key(
            Path(os.environ["CINDERMOTE_OBSERVER_KEY"]), name="observer key", lengths={32, 48, 64}, private=True,
        )
        notary_path = os.environ["CINDERMOTE_NOTARY_KEY"]
        notary_public = public_key_bytes(load_notary_private_key(notary_path))
        artifact = decode_artifact(request)
        budgets = _budgets(request["limits"])
        base = Path(os.environ.get("THYSIA_DIAKONOS_EVIDENCE_DIR", Path.home() / ".local" / "share" / "thysia"))
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        metadata = base.lstat()
        if base.is_symlink() or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
            raise EngineUnavailable("evidence directory must be private")
        # Never follow or overwrite a previously populated run directory.
        evidence_root = base / run_id
        evidence_root.mkdir(mode=0o700)
        quarantine_dir = evidence_root / "quarantine"
        receipt_dir = evidence_root / "receipts"
        quarantine_dir.mkdir(mode=0o700)
        receipt_dir.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(prefix="thysia-cindermote-") as workspace:
            target = Path(workspace) / "artifact.target"
            target.write_bytes(artifact)
            result = run_agent_probe(
                target,
                model=ModelConfig("openai-compatible", os.environ["THYSIA_DIAKONOS_MODEL_ID"], os.environ["THYSIA_DIAKONOS_MODEL_ENDPOINT"]),
                api_key=bytearray(os.environ["THYSIA_DIAKONOS_API_KEY"].encode()),
                observer_key=observer,
                quarantine_public_key_path=os.environ["CINDERMOTE_QUARANTINE_PUBLIC_KEY"],
                notary_key_path=notary_path,
                quarantine_dir=quarantine_dir,
                receipt_dir=receipt_dir,
                target_type=TARGET_TYPES[request["media_type"]],
                budgets=budgets.copy(),
            )
        context = _ProbeContext(receipt_dir, result.job_id, observer, notary_public, sha256_bytes(artifact), budgets)
        return map_receipt_to_outcome(result.envelope, run_id, context=context)


def build_engine(name: str, *, allow_fixture: bool, cindermote_root: str | None = None) -> Engine:
    if name == "fixture":
        if not allow_fixture:
            raise EngineUnavailable("the fixture engine is not containment; pass --allow-fixture-engine to use it")
        return FixtureEngine()
    if name == "cindermote":
        return CindermoteEngine(cindermote_root)
    raise EngineUnavailable(f"unknown engine: {name}")
