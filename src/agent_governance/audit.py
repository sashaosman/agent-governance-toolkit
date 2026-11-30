"""Append only audit log for governance decisions.

Every evaluation, allowed or not, gets one record. If it is not in the log,
it did not happen; that is the standard auditors actually hold you to.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from .context import ActionContext, PolicyResult


@dataclass
class AuditRecord:
    timestamp: str
    caller_id: str
    agent_id: str
    purpose: str
    resource: str
    classification: str
    destination: str
    tool: str
    decision: str
    rule: str
    reason: str
    prev_hash: str
    record_hash: str


class AuditLog:
    """Hash chained, append only. Tampering with a past record breaks every
    hash after it, which makes quiet edits visible.
    """

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []

    def append(self, ctx: ActionContext, result: PolicyResult) -> AuditRecord:
        prev_hash = self._records[-1].record_hash if self._records else "GENESIS"
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "caller_id": ctx.caller_id,
            "agent_id": ctx.agent_id,
            "purpose": ctx.purpose,
            "resource": ctx.resource,
            "classification": ctx.classification.value,
            "destination": ctx.destination,
            "tool": ctx.tool,
            "decision": result.decision.value,
            "rule": result.rule,
            "reason": result.reason,
            "prev_hash": prev_hash,
        }
        record_hash = hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode()
        ).hexdigest()
        record = AuditRecord(**payload, record_hash=record_hash)
        self._records.append(record)
        return record

    def verify_chain(self) -> bool:
        prev = "GENESIS"
        for record in self._records:
            if record.prev_hash != prev:
                return False
            payload = asdict(record)
            expected = payload.pop("record_hash")
            payload.pop("prev_hash")
            payload["prev_hash"] = prev
            digest = hashlib.sha256(
                json.dumps(payload, sort_keys=True).encode()
            ).hexdigest()
            if digest != expected:
                return False
            prev = record.record_hash
        return True

    def records(self) -> list[AuditRecord]:
        return list(self._records)

    def blocked(self) -> list[AuditRecord]:
        return [r for r in self._records if r.decision == "block"]
