"""Append-only, hash-chained event log for one inspection run."""

from __future__ import annotations

import time
from typing import Any

from .canonical import sha256_hex

EVENT_VERSION = "thysia-event.v1"
ZERO_HASH = "NONE"


def event_id(run_id: str, sequence: int, code: str, detail: dict[str, Any]) -> str:
    return "evt_" + sha256_hex(
        {"run_id": run_id, "sequence": sequence, "code": code, "detail": detail}
    )[:16]


class EventLog:
    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        # Uptime in nanoseconds can exceed the exact JSON range after 104 days.
        self._start_ns = time.monotonic_ns()
        self.events: list[dict[str, Any]] = []
        self.head: str = ZERO_HASH

    def append(
        self,
        code: str,
        authority: str,
        component: str,
        decision: str,
        detail: dict[str, Any] | None = None,
        *,
        monotonic_ns: int | None = None,
    ) -> dict[str, Any]:
        sequence = len(self.events)
        timestamp = time.monotonic_ns() - self._start_ns if monotonic_ns is None else monotonic_ns
        detail = detail or {}
        event: dict[str, Any] = {
            "event_version": EVENT_VERSION,
            "event_id": event_id(self.run_id, sequence, code, detail),
            "run_id": self.run_id,
            "sequence": sequence,
            "monotonic_ns": timestamp,
            "code": code,
            "authority": authority,
            "component": component,
            "decision": decision,
            "detail": detail,
            "previous_event_hash": self.head,
        }
        event["event_hash"] = sha256_hex(event)
        self.head = event["event_hash"]
        self.events.append(event)
        return event
