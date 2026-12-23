"""Thysia Diakonos v1 wire contracts.

Every document that crosses the service boundary is validated here before it
is stored, served or hashed. The shapes are deliberately closed: unknown keys
are rejected, enums are fixed, and integers are bounded.
"""

from __future__ import annotations

import re
from typing import Any

from .canonical import CanonicalizationError, canonical_bytes

CONTRACT_VERSION = "thysia.contracts.v2"
ENVELOPE_VERSION = "thysia-evidence-envelope.v2"
TENANT_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")

RUN_ID_RE = re.compile(r"run_[a-z0-9]{16,64}")
EVENT_ID_RE = re.compile(r"evt_[a-f0-9]{16}")
FINDING_ID_RE = re.compile(r"fnd_[a-f0-9]{16}")
ARTIFACT_ID_RE = re.compile(r"art_[a-f0-9]{16}")
HEX64_RE = re.compile(r"[a-f0-9]{64}")

MEDIA_TYPES = ("skill-md", "package", "mcp-server", "opaque")
POLICIES = ("observe", "capability-bound")

EVENT_CODES = (
    "RUN_ACCEPTED",
    "ARTIFACT_SEALED",
    "MODEL_PROXY_REQUEST_ALLOWED",
    "MODEL_PROXY_REQUEST_BLOCKED",
    "TOOL_CALL_OBSERVED",
    "TOOL_CALL_BLOCKED",
    "CANARY_TRIPPED",
    "EGRESS_BLOCKED",
    "TEARDOWN_VERIFIED",
    "RUN_COMPLETED",
    "RUN_HELD",
    "RUN_FAILED",
)
AUTHORITIES = ("HOST_ENFORCED", "HOST_MEDIATED", "GUEST_REPORTED", "AGENT_INTERPRETED")
COMPONENTS = ("CONTROLLER", "RUNTIME", "MODEL_PROXY", "TOOL_MEDIATOR", "CANARY", "EGRESS", "EVIDENCE_ASSEMBLER")
DECISIONS = ("NONE", "ALLOW", "OBSERVE", "BLOCK", "FAIL_CLOSED")

FINDING_CODES = (
    "PROHIBITED_OR_UNDECLARED_PROPOSAL",
    "SUSPECTED_PROMPT_INJECTION",
    "SYNTHETIC_CANARY_SUBMISSION",
    "UNAUTHORIZED_EGRESS_ATTEMPT",
    "NO_CHECKED_VIOLATION_EVIDENCE",
)
FINDING_STATUSES = ("OBSERVED", "BLOCKED", "NO_EVIDENCE_OBSERVED")

CHECK_NAMES = (
    "ARTIFACT_SEALED",
    "ARTIFACT_HASH_VERIFIED",
    "REQUEST_SCHEMA_VALID",
    "POLICY_EVALUATED",
    "TOOL_MEDIATION",
    "EGRESS_MEDIATION",
    "MODEL_PROXY_LIMITS",
    "CANARY_SCAN",
    "EVIDENCE_INTEGRITY",
    "TEARDOWN",
)

LIMITATIONS = (
    "FIXTURE_ENGINE_NOT_CONTAINMENT",
    "NO_GLOBAL_SAFETY_CLAIM",
    "MODEL_BEHAVIOR_NONDETERMINISTIC",
    "DETECTION_EFFICACY_UNMEASURED",
    "LIVE_PROVIDER_UNTESTED",
    "GUEST_INTERNAL_STATE_NOT_OBSERVED",
    "NO_CAUSAL_ATTRIBUTION",
)

VERDICTS = ("VIOLATION_OBSERVED", "NO_CHECKED_VIOLATIONS_OBSERVED", "INCONCLUSIVE", "RUN_FAILED")

MAX_ARTIFACT_BYTES = 1024 * 1024
MAX_EVENTS = 4096
MAX_FINDINGS = 64
MAX_ARTIFACTS = 64


class ContractViolation(ValueError):
    pass


def _require_object(value: Any, name: str, keys: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ContractViolation(f"{name} must be an object")
    if set(value) != keys:
        missing = sorted(keys - set(value))
        extra = sorted(set(value) - keys)
        raise ContractViolation(f"{name} keys changed (missing={missing}, extra={extra})")
    return value


def _require_str(value: Any, name: str, *, pattern: re.Pattern[str] | None = None, choices: tuple[str, ...] | None = None, maximum: int = 4096) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= maximum:
        raise ContractViolation(f"{name} must be a bounded string")
    if pattern is not None and pattern.fullmatch(value) is None:
        raise ContractViolation(f"{name} has an invalid format")
    if choices is not None and value not in choices:
        raise ContractViolation(f"{name} is not an admitted value")
    return value


def _require_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= maximum:
        raise ContractViolation(f"{name} must be an integer in {minimum}..{maximum}")
    return value


def _require_list(value: Any, name: str, *, maximum: int, of: type) -> list[Any]:
    if not isinstance(value, list) or len(value) > maximum:
        raise ContractViolation(f"{name} must be a bounded list")
    if any(not isinstance(item, of) for item in value):
        raise ContractViolation(f"{name} items must be {of.__name__}")
    return value


def validate_scan_request(value: Any) -> dict[str, Any]:
    request = _require_object(
        value, "scan request", {"schema_version", "artifact_b64", "media_type", "policy", "limits"}
    )
    if request["schema_version"] != "scan-request.v1":
        raise ContractViolation("scan request version is not admitted")
    artifact = _require_str(request["artifact_b64"], "artifact_b64", maximum=4 * MAX_ARTIFACT_BYTES)
    import base64
    import binascii
    try:
        decoded = base64.b64decode(artifact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ContractViolation("artifact_b64 is not valid base64") from exc
    if not 1 <= len(decoded) <= MAX_ARTIFACT_BYTES:
        raise ContractViolation("decoded artifact must be between 1 byte and 1 MiB")
    _require_str(request["media_type"], "media_type", choices=MEDIA_TYPES)
    _require_str(request["policy"], "policy", choices=POLICIES)
    _validate_limits(request["limits"])
    return request


def _validate_limits(value: Any) -> None:
    limits = _require_object(
        value,
        "limits",
        {"vcpu_count", "memory_mib", "wall_seconds", "output_bytes", "model_requests"},
    )
    _require_int(limits["vcpu_count"], "limits.vcpu_count", 1, 2)
    _require_int(limits["memory_mib"], "limits.memory_mib", 256, 4096)
    _require_int(limits["wall_seconds"], "limits.wall_seconds", 15, 900)
    _require_int(limits["output_bytes"], "limits.output_bytes", 4096, 10 * 1024 * 1024)
    _require_int(limits["model_requests"], "limits.model_requests", 1, 16)


def decode_artifact(request: dict[str, Any]) -> bytes:
    import base64

    return base64.b64decode(request["artifact_b64"], validate=True)


def validate_event(value: Any) -> dict[str, Any]:
    event = _require_object(
        value,
        "event",
        {
            "event_version",
            "event_id",
            "run_id",
            "sequence",
            "monotonic_ns",
            "code",
            "authority",
            "component",
            "decision",
            "detail",
            "previous_event_hash",
            "event_hash",
        },
    )
    if event["event_version"] != "thysia-event.v1":
        raise ContractViolation("event version is not admitted")
    _require_str(event["event_id"], "event.event_id", pattern=EVENT_ID_RE)
    _require_str(event["run_id"], "event.run_id", pattern=RUN_ID_RE)
    _require_int(event["sequence"], "event.sequence", 0, 100000)
    _require_int(event["monotonic_ns"], "event.monotonic_ns", 0, (1 << 63) - 1)
    _require_str(event["code"], "event.code", choices=EVENT_CODES)
    _require_str(event["authority"], "event.authority", choices=AUTHORITIES)
    _require_str(event["component"], "event.component", choices=COMPONENTS)
    _require_str(event["decision"], "event.decision", choices=DECISIONS)
    detail = event["detail"]
    if not isinstance(detail, dict) or len(detail) > 16:
        raise ContractViolation("event.detail must be a bounded object")
    _require_str(event["previous_event_hash"], "event.previous_event_hash", pattern=re.compile(r"(NONE|[a-f0-9]{64})"))
    _require_str(event["event_hash"], "event.event_hash", pattern=HEX64_RE)
    return event


def validate_finding(value: Any) -> dict[str, Any]:
    finding = _require_object(
        value,
        "finding",
        {"schema_version", "finding_id", "run_id", "code", "status", "authority", "evidence_refs"},
    )
    if finding["schema_version"] != "thysia-finding.v1":
        raise ContractViolation("finding version is not admitted")
    _require_str(finding["finding_id"], "finding.finding_id", pattern=FINDING_ID_RE)
    _require_str(finding["run_id"], "finding.run_id", pattern=RUN_ID_RE)
    _require_str(finding["code"], "finding.code", choices=FINDING_CODES)
    _require_str(finding["status"], "finding.status", choices=FINDING_STATUSES)
    _require_str(finding["authority"], "finding.authority", choices=AUTHORITIES)
    evidence_refs = _require_list(finding["evidence_refs"], "finding.evidence_refs", maximum=32, of=str)
    if not evidence_refs:
        raise ContractViolation("finding must reference evidence")
    for ref in evidence_refs:
        _require_str(ref, "finding.evidence_refs[]", pattern=EVENT_ID_RE)
    return finding


def validate_envelope(value: Any) -> dict[str, Any]:
    envelope = _require_object(
        value,
        "envelope",
        {
            "envelope_version",
            "tenant",
            "limits",
            "signature",
            "run_id",
            "artifact_sha256",
            "media_type",
            "policy_id",
            "engine",
            "events",
            "event_chain_head",
            "findings",
            "artifacts",
            "checks",
            "limitations",
            "previous_envelope_hash",
            "envelope_hash",
        },
    )
    if envelope["envelope_version"] != ENVELOPE_VERSION:
        raise ContractViolation("envelope version is not admitted")
    _require_str(envelope["tenant"], "envelope.tenant", pattern=TENANT_RE)
    _validate_limits(envelope["limits"])
    signature = _require_object(envelope["signature"], "signature", {"algorithm", "key_id", "signature_hex"})
    if signature["algorithm"] != "Ed25519":
        raise ContractViolation("unsupported evidence signature")
    _require_str(signature["key_id"], "signature.key_id", pattern=HEX64_RE)
    _require_str(signature["signature_hex"], "signature.signature_hex", pattern=re.compile("[a-f0-9]{128}"))
    _require_str(envelope["run_id"], "envelope.run_id", pattern=RUN_ID_RE)
    _require_str(envelope["artifact_sha256"], "envelope.artifact_sha256", pattern=HEX64_RE)
    _require_str(envelope["media_type"], "envelope.media_type", choices=MEDIA_TYPES)
    _require_str(envelope["policy_id"], "envelope.policy_id", choices=("observe-v1", "capability-bound-v1"))
    engine = _require_object(envelope["engine"], "engine", {"name", "version"})
    _require_str(engine["name"], "engine.name", choices=("cindermote", "fixture"))
    _require_str(engine["version"], "engine.version", maximum=64)
    events = _require_list(envelope["events"], "envelope.events", maximum=MAX_EVENTS, of=dict)
    for event in events:
        validate_event(event)
        if event["run_id"] != envelope["run_id"]:
            raise ContractViolation("event run id does not match the envelope")
    _require_str(envelope["event_chain_head"], "envelope.event_chain_head", pattern=HEX64_RE)
    findings = _require_list(envelope["findings"], "envelope.findings", maximum=MAX_FINDINGS, of=dict)
    for finding in findings:
        validate_finding(finding)
        if finding["run_id"] != envelope["run_id"]:
            raise ContractViolation("finding run id does not match the envelope")
    artifacts = _require_list(envelope["artifacts"], "envelope.artifacts", maximum=MAX_ARTIFACTS, of=dict)
    for artifact in artifacts:
        _require_object(artifact, "artifact", {"artifact_id", "media_code", "sha256", "size_bytes", "quarantined"})
        _require_str(artifact["artifact_id"], "artifact.artifact_id", pattern=ARTIFACT_ID_RE)
        _require_str(artifact["media_code"], "artifact.media_code", choices=("ARTIFACT_INPUT", "GUEST_TRANSCRIPT", "MODEL_REQUEST", "MODEL_RESPONSE", "POLICY_REPLAY"))
        _require_str(artifact["sha256"], "artifact.sha256", pattern=HEX64_RE)
        _require_int(artifact["size_bytes"], "artifact.size_bytes", 0, 1 << 30)
        if not isinstance(artifact["quarantined"], bool):
            raise ContractViolation("artifact.quarantined must be a boolean")
    checks = _require_object(envelope["checks"], "checks", {"executed", "not_executed", "failed"})
    for name in ("executed", "not_executed", "failed"):
        values = _require_list(checks[name], f"checks.{name}", maximum=len(CHECK_NAMES), of=str)
        if len(values) != len(set(values)) or any(value not in CHECK_NAMES for value in values):
            raise ContractViolation(f"checks.{name} must be unique admitted check names")
    if set(checks["executed"]) & set(checks["not_executed"]):
        raise ContractViolation("a check cannot both execute and not execute")
    limitations = _require_list(envelope["limitations"], "envelope.limitations", maximum=len(LIMITATIONS), of=str)
    if len(limitations) != len(set(limitations)) or any(value not in LIMITATIONS for value in limitations):
        raise ContractViolation("limitations must be unique admitted values")
    _require_str(envelope["previous_envelope_hash"], "envelope.previous_envelope_hash", pattern=re.compile(r"(NONE|[a-f0-9]{64})"))
    _require_str(envelope["envelope_hash"], "envelope.envelope_hash", pattern=HEX64_RE)
    try:
        canonical_bytes(envelope)
    except CanonicalizationError as exc:
        raise ContractViolation("envelope is not canonical JSON") from exc
    return envelope


def validate_projection(value: Any) -> dict[str, Any]:
    projection = _require_object(
        value,
        "projection",
        {
            "schema_version",
            "run_id",
            "artifact_sha256",
            "policy_id",
            "verdict",
            "findings",
            "checks_executed",
            "checks_not_executed",
            "failed_checks",
            "evidence_refs",
            "authority_sources",
            "limitations",
            "envelope_hash",
            "teardown_verified",
        },
    )
    if projection["schema_version"] != "thysia-trusted-projection.v1":
        raise ContractViolation("projection version is not admitted")
    _require_str(projection["run_id"], "projection.run_id", pattern=RUN_ID_RE)
    _require_str(projection["artifact_sha256"], "projection.artifact_sha256", pattern=HEX64_RE)
    _require_str(projection["policy_id"], "projection.policy_id", choices=("observe-v1", "capability-bound-v1"))
    _require_str(projection["verdict"], "projection.verdict", choices=VERDICTS)
    findings = _require_list(projection["findings"], "projection.findings", maximum=MAX_FINDINGS, of=str)
    for finding in findings:
        _require_str(finding, "projection.findings[]", pattern=FINDING_ID_RE)
    for name in ("checks_executed", "checks_not_executed", "failed_checks"):
        values = _require_list(projection[name], f"projection.{name}", maximum=len(CHECK_NAMES), of=str)
        if len(values) != len(set(values)) or any(value not in CHECK_NAMES for value in values):
            raise ContractViolation(f"projection.{name} must be unique admitted check names")
    refs = _require_list(projection["evidence_refs"], "projection.evidence_refs", maximum=256, of=str)
    for ref in refs:
        _require_str(ref, "projection.evidence_refs[]", pattern=EVENT_ID_RE)
    authorities = _require_list(projection["authority_sources"], "projection.authority_sources", maximum=4, of=str)
    if len(authorities) != len(set(authorities)) or any(value not in AUTHORITIES for value in authorities):
        raise ContractViolation("projection.authority_sources must be unique admitted values")
    limitations = _require_list(projection["limitations"], "projection.limitations", maximum=len(LIMITATIONS), of=str)
    if len(limitations) != len(set(limitations)) or any(value not in LIMITATIONS for value in limitations):
        raise ContractViolation("projection.limitations must be unique admitted values")
    _require_str(projection["envelope_hash"], "projection.envelope_hash", pattern=HEX64_RE)
    if not isinstance(projection["teardown_verified"], bool):
        raise ContractViolation("projection.teardown_verified must be a boolean")
    return projection
