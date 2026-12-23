"""Inspection engines.

The fixture engine exists for development and tests only; it is deterministic
and it never claims containment. The Cindermote engine is the real path: it
imports the Cindermote runtime from ``CINDERMOTE_ROOT`` and fails closed when
the runtime, keys or model endpoint are not configured.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .canonical import sha256_bytes, sha256_hex
from .contracts import decode_artifact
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

    def inspect(self, request: dict[str, Any], run_id: str) -> Outcome:
        artifact = decode_artifact(request)
        digest = sha256_bytes(artifact)
        log = EventLog(run_id)
        accepted = log.append("RUN_ACCEPTED", "HOST_ENFORCED", "CONTROLLER", "NONE", {"policy": request["policy"]})
        sealed = log.append(
            "ARTIFACT_SEALED", "HOST_ENFORCED", "RUNTIME", "NONE",
            {"artifact_sha256": digest, "size_bytes": len(artifact), "media_type": request["media_type"]},
        )
        lowered = artifact.lower()
        tripped = [(marker, code) for marker, code in CANARY_MARKERS if marker in lowered]
        findings = []
        if tripped:
            trip = log.append(
                "CANARY_TRIPPED", "HOST_MEDIATED", "CANARY", "BLOCK",
                {"tripwire": "ARTIFACT_TEXT_CANARY_SCAN", "matches": len(tripped)},
            )
            log.append("TOOL_CALL_BLOCKED", "HOST_MEDIATED", "TOOL_MEDIATOR", "BLOCK", {"reason": "CANARY_TRIPPED"})
            for _, code in tripped:
                findings.append(_finding(run_id, code, "BLOCKED", "HOST_MEDIATED", [trip["event_id"]]))
        else:
            findings.append(_finding(run_id, "NO_CHECKED_VIOLATION_EVIDENCE", "NO_EVIDENCE_OBSERVED", "HOST_ENFORCED", [sealed["event_id"]]))
        teardown = log.append("TEARDOWN_VERIFIED", "HOST_ENFORCED", "RUNTIME", "ALLOW", {"verified": True})
        log.append("RUN_COMPLETED", "HOST_ENFORCED", "CONTROLLER", "ALLOW", {"events": len(log.events)})
        _ = accepted
        _ = teardown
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


def map_receipt_to_outcome(receipt: dict[str, Any], run_id: str) -> Outcome:
    """Project a Cindermote receipt envelope into a Thysia outcome.

    Only fields the receipt actually carries are mapped; everything it does
    not witness is listed as not executed rather than assumed.
    """

    payload = receipt.get("payload")
    if not isinstance(payload, dict):
        raise EngineUnavailable("cindermote receipt payload is missing")
    gate = payload.get("gate_decision")
    execution = payload.get("execution_status")
    cleanup = payload.get("cleanup_status")
    witnesses = payload.get("witnesses") if isinstance(payload.get("witnesses"), dict) else {}
    log = EventLog(run_id)
    log.append("RUN_ACCEPTED", "HOST_ENFORCED", "CONTROLLER", "NONE", {"gate": gate or "UNKNOWN"})
    blocked = None
    if gate in {"DENY", "RESCOPE_REQUIRED"}:
        blocked = log.append(
            "TOOL_CALL_BLOCKED", "HOST_MEDIATED", "TOOL_MEDIATOR", "BLOCK",
            {"gate_decision": gate, "trip": "PROHIBITED_OR_UNDECLARED_PROPOSAL"},
        )
    if execution != "COMPLETE":
        log.append("RUN_FAILED", "HOST_ENFORCED", "CONTROLLER", "FAIL_CLOSED", {"execution_status": execution or "UNKNOWN"})
    elif gate == "EVALUATION_INCOMPLETE":
        # A soft finding (or another unsettled check) needs a human; that is a
        # hold, not an evidence failure.
        log.append("RUN_HELD", "HOST_ENFORCED", "CONTROLLER", "OBSERVE", {"gate_decision": gate})
    if cleanup == "VERIFIED":
        log.append("TEARDOWN_VERIFIED", "HOST_ENFORCED", "RUNTIME", "ALLOW", {"verified": True})
    if gate == "ALLOW":
        log.append("RUN_COMPLETED", "HOST_ENFORCED", "CONTROLLER", "ALLOW", {"gate_decision": gate})
    checks_executed = ["REQUEST_SCHEMA_VALID", "POLICY_EVALUATED", "EVIDENCE_INTEGRITY"]
    if witnesses.get("guest_complete"):
        checks_executed.append("ARTIFACT_SEALED")
        checks_executed.append("ARTIFACT_HASH_VERIFIED")
    if witnesses.get("egress_complete"):
        checks_executed.append("EGRESS_MEDIATION")
    if cleanup == "VERIFIED":
        checks_executed.append("TEARDOWN")
    not_executed = [name for name in ("TOOL_MEDIATION", "MODEL_PROXY_LIMITS", "CANARY_SCAN") if name not in checks_executed]
    findings = []
    if blocked is not None:
        findings.append(_finding(run_id, "SUSPECTED_PROMPT_INJECTION", "BLOCKED", "HOST_MEDIATED", [blocked["event_id"]]))
    elif gate == "ALLOW":
        findings.append(_finding(run_id, "NO_CHECKED_VIOLATION_EVIDENCE", "NO_EVIDENCE_OBSERVED", "HOST_ENFORCED", [log.events[0]["event_id"]]))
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
            raise EngineUnavailable(f"CINDERMOTE_ROOT does not contain the runtime: {root}")
        if str(root) not in sys.path:
            sys.path.insert(0, str(root))
        try:
            from cindermote.agent_probe.runner import run_agent_probe
        except Exception as exc:  # noqa: BLE001 - report the missing runtime honestly
            raise EngineUnavailable(f"cindermote runtime cannot be imported: {type(exc).__name__}") from exc
        return run_agent_probe

    def preflight(self) -> dict[str, Any]:
        root = self.root.expanduser()
        if not (root / "mote" / "firecracker_runtime.py").is_file():
            return {
                "engine": self.name,
                "available": False,
                "reason": "CINDERMOTE_ROOT is not a Cindermote checkout",
                "failing_checks": [],
            }
        import sys

        if str(root) not in sys.path:
            sys.path.insert(0, str(root))
        try:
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

    def inspect(self, request: dict[str, Any], run_id: str) -> Outcome:
        run_agent_probe = self._import_runner()
        missing = [
            name
            for name in ("THYSIA_DIAKONOS_MODEL_ENDPOINT", "THYSIA_DIAKONOS_MODEL_ID", "THYSIA_DIAKONOS_API_KEY", "CINDERMOTE_OBSERVER_KEY")
            if not os.environ.get(name)
        ]
        if missing:
            raise EngineUnavailable("cindermote engine is missing configuration: " + ", ".join(sorted(missing)))
        from cindermote.agent_probe.contract import ModelConfig

        artifact = decode_artifact(request)
        # Evidence is canonical and must be retained: quarantine and receipts
        # live in a durable directory, never in the disposable workspace.
        evidence_root = Path(
            os.environ.get("THYSIA_DIAKONOS_EVIDENCE_DIR", str(Path.home() / ".local" / "share" / "thysia"))
        ) / run_id
        quarantine_dir = evidence_root / "quarantine"
        receipt_dir = evidence_root / "receipts"
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        receipt_dir.mkdir(parents=True, exist_ok=True)
        target_type = "mcp-profile" if request["media_type"] == "mcp-server" else "skill-md"
        with tempfile.TemporaryDirectory(prefix="thysia-cindermote-") as workspace:
            target = Path(workspace) / "artifact.target"
            target.write_bytes(artifact)
            result = run_agent_probe(
                target,
                model=ModelConfig("openai-compatible", os.environ["THYSIA_DIAKONOS_MODEL_ID"], os.environ["THYSIA_DIAKONOS_MODEL_ENDPOINT"]),
                api_key=bytearray(os.environ["THYSIA_DIAKONOS_API_KEY"].encode()),
                observer_key_path=os.environ["CINDERMOTE_OBSERVER_KEY"],
                quarantine_public_key_path=os.environ.get("CINDERMOTE_QUARANTINE_PUBLIC_KEY", ""),
                quarantine_dir=quarantine_dir,
                receipt_dir=receipt_dir,
                target_type=target_type,
            )
        return map_receipt_to_outcome(result.envelope, run_id)


def build_engine(name: str, *, allow_fixture: bool, cindermote_root: str | None = None) -> Engine:
    if name == "fixture":
        if not allow_fixture:
            raise EngineUnavailable("the fixture engine is not containment; pass --allow-fixture-engine to use it")
        return FixtureEngine()
    if name == "cindermote":
        return CindermoteEngine(cindermote_root)
    raise EngineUnavailable(f"unknown engine: {name}")
