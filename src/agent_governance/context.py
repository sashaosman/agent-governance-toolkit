"""Core types for agent governance decisions."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Decision(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    REQUIRE_APPROVAL = "require_approval"
    REDACT = "redact"


class DataClassification(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


@dataclass(frozen=True)
class ActionContext:
    """Everything known about an agent action at the moment it is attempted.

    Governance only works if the decision is made with the full context:
    who is calling, which agent is acting, why, what resource is touched,
    how sensitive the data is, and where the result is going.
    """

    caller_id: str
    agent_id: str
    purpose: str
    resource: str
    classification: DataClassification
    destination: str
    tool: str
    arguments: dict = field(default_factory=dict)


@dataclass(frozen=True)
class PolicyResult:
    decision: Decision
    rule: str
    reason: str

    @property
    def allowed(self) -> bool:
        return self.decision in (Decision.ALLOW, Decision.REDACT)
