"""Policy engine: evaluates an ActionContext and returns a decision.

Rules are checked in a fixed order and the first match wins, so behaviour is
predictable and every decision can be explained by naming the rule that fired.
"""

from __future__ import annotations

from .context import ActionContext, DataClassification, Decision, PolicyResult
from .rbac import Directory

def destination_matches(destination: str, patterns: set[str]) -> bool:
    """Does destination match any entry in a destination list?

    Entries are exact names, a trailing wildcard (``partner-*`` matches
    ``partner-eu`` and ``partner-us``), or a leading subdomain wildcard
    (``*.partner.example`` matches ``api.partner.example`` but not the
    bare ``partner.example``). One vendor usually means a family of
    hosts, and listing every subdomain by hand is how one gets missed.
    """
    for pattern in patterns:
        if pattern == "*":
            return True
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".partner.example"
            if destination.endswith(suffix) and len(destination) > len(suffix):
                return True
        elif pattern.endswith("*"):
            if destination.startswith(pattern[:-1]):
                return True
        elif destination == pattern:
            return True
    return False


_CLASSIFICATION_ORDER = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 1,
    DataClassification.CONFIDENTIAL: 2,
    DataClassification.RESTRICTED: 3,
}


class PolicyEngine:
    def __init__(
        self,
        directory: Directory,
        approved_purposes: dict[str, set[str]] | None = None,
        external_destinations: set[str] | None = None,
        approval_tools: set[str] | None = None,
        denied_destinations: set[str] | None = None,
    ) -> None:
        self.directory = directory
        # resource prefix -> purposes allowed to touch it
        self.approved_purposes = approved_purposes or {}
        # destinations considered outside the trust boundary
        self.external_destinations = external_destinations or set()
        # destinations nothing may be sent to, full stop. different from
        # external_destinations: those redact sensitive payloads, these
        # block even a public one. think a vendor you cut off, or a region
        # legal told you to stay out of.
        self.denied_destinations = denied_destinations or set()
        # tools that always need a human in the loop
        self.approval_tools = approval_tools or set()

    def evaluate(self, ctx: ActionContext) -> PolicyResult:
        roles = self.directory.effective_roles(ctx.caller_id, ctx.agent_id)
        if not roles:
            return PolicyResult(
                Decision.BLOCK,
                "identity",
                "Caller and agent share no role; the agent cannot act on this "
                "caller's behalf.",
            )

        granted = [self.directory.role(name) for name in roles]
        granted = [r for r in granted if r is not None]

        if not any(ctx.tool in r.tools for r in granted):
            return PolicyResult(
                Decision.BLOCK,
                "tool_permission",
                f"No effective role grants tool '{ctx.tool}'.",
            )

        def resource_granted(pattern: str) -> bool:
            if pattern.endswith("*"):
                return ctx.resource.startswith(pattern.rstrip("*"))
            return ctx.resource == pattern or ctx.resource.startswith(
                pattern.rstrip("/") + "/"
            )

        if not any(
            resource_granted(pattern) for r in granted for pattern in r.resources
        ):
            return PolicyResult(
                Decision.BLOCK,
                "resource_permission",
                f"No effective role grants resource '{ctx.resource}'.",
            )

        ceiling = max(
            _CLASSIFICATION_ORDER[DataClassification(r.max_classification)]
            for r in granted
        )
        if _CLASSIFICATION_ORDER[ctx.classification] > ceiling:
            return PolicyResult(
                Decision.BLOCK,
                "data_classification",
                f"{ctx.classification.value} data exceeds the role ceiling.",
            )

        for prefix, purposes in self.approved_purposes.items():
            if ctx.resource.startswith(prefix) and ctx.purpose not in purposes:
                return PolicyResult(
                    Decision.BLOCK,
                    "purpose_binding",
                    f"Purpose '{ctx.purpose}' is not approved for "
                    f"'{prefix}' resources.",
                )

        if destination_matches(ctx.destination, self.denied_destinations):
            return PolicyResult(
                Decision.BLOCK,
                "destination_denied",
                f"Destination '{ctx.destination}' is denied outright; "
                "no data may be sent there at any classification.",
            )

        if (
            destination_matches(ctx.destination, self.external_destinations)
            and ctx.classification
            in (DataClassification.CONFIDENTIAL, DataClassification.RESTRICTED)
        ):
            return PolicyResult(
                Decision.REDACT,
                "data_transfer",
                "Sensitive data leaving the trust boundary must be redacted "
                "before transfer.",
            )

        if ctx.tool in self.approval_tools:
            return PolicyResult(
                Decision.REQUIRE_APPROVAL,
                "human_approval",
                f"Tool '{ctx.tool}' requires human approval before it runs.",
            )

        return PolicyResult(Decision.ALLOW, "default_allow", "All checks passed.")
