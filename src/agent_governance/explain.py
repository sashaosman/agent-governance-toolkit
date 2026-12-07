"""Plain text explanations of policy decisions.

A PolicyResult already names the rule that fired, but "purpose_binding"
means nothing to the support lead whose export just got blocked. This
turns a result into a sentence that can be pasted into a ticket or shown
to the caller, without them needing to know the rule names.
"""

from __future__ import annotations

from .context import ActionContext, Decision, PolicyResult

_OPENING = {
    Decision.ALLOW: "Allowed",
    Decision.BLOCK: "Blocked",
    Decision.REDACT: "Allowed, with sensitive data masked on the way out",
    Decision.REQUIRE_APPROVAL: "Held for a human to approve before it runs",
}


def explain(result: PolicyResult, ctx: ActionContext) -> str:
    """One short paragraph: what happened, to what, and why."""
    opening = _OPENING[result.decision]
    return (
        f"{opening}: {ctx.caller_id} asked {ctx.agent_id} to run "
        f"{ctx.tool} on {ctx.resource} for {ctx.purpose}, sending the "
        f"result to {ctx.destination}. {result.reason}"
    )
