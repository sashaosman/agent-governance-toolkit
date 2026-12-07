"""Gateway: the enforcement point that sits in the execution path.

Tools are never called directly. They are called through the gateway, which
evaluates policy first and only executes when the decision allows it. This is
the difference between governance as documentation and governance as code.
"""

from __future__ import annotations

from typing import Callable

from .audit import AuditLog
from .context import ActionContext, Decision
from .engine import PolicyEngine
from .redaction import Redactor


class BlockedError(Exception):
    pass


class ApprovalRequired(Exception):
    pass


class Gateway:
    def __init__(
        self,
        engine: PolicyEngine,
        audit: AuditLog,
        redactor: Redactor | None = None,
        dry_run: bool = False,
    ) -> None:
        self.engine = engine
        self.audit = audit
        self.redactor = redactor or Redactor()
        self.dry_run = dry_run
        self._tools: dict[str, Callable] = {}

    def register(self, name: str, fn: Callable) -> None:
        self._tools[name] = fn

    def preview(self, ctx: ActionContext):
        """Evaluate a call without executing anything.

        Returns the PolicyResult instead of raising, so a caller testing a
        policy change can look at blocks and approval gates as data. Nothing
        runs and nothing is written to the audit log: a dry run that left
        audit records behind would make the log claim things happened that
        never did.
        """
        return self.engine.evaluate(ctx)

    def call(self, ctx: ActionContext, dry_run: bool | None = None, **kwargs):
        if self.dry_run if dry_run is None else dry_run:
            return self.preview(ctx)
        result = self.engine.evaluate(ctx)
        self.audit.append(ctx, result)

        if result.decision == Decision.BLOCK:
            raise BlockedError(f"{result.rule}: {result.reason}")
        if result.decision == Decision.REQUIRE_APPROVAL:
            raise ApprovalRequired(f"{result.rule}: {result.reason}")
        if ctx.tool not in self._tools:
            raise KeyError(f"Tool '{ctx.tool}' is not registered")

        output = self._tools[ctx.tool](**kwargs)
        if result.decision == Decision.REDACT:
            # Mask by value, not just by field name: PII hides inside
            # free text fields, and a key based pass misses all of it.
            # Clearly named secret fields still get masked wholesale,
            # even when the value does not match a known pattern.
            if isinstance(output, dict):
                output = {
                    k: "***" if _sensitive(k) else self.redactor.redact_value(v)
                    for k, v in output.items()
                }
            else:
                output = self.redactor.redact_value(output)
        return output


def _sensitive(key: str) -> bool:
    markers = ("ssn", "password", "secret", "token", "email", "phone", "card")
    return any(m in key.lower() for m in markers)
