# Agent Governance Toolkit

Policy enforcement for enterprise AI agents, in the execution path.

Most agent frameworks hand the model a set of tools and a service account,
then hope for the best. In an enterprise that is not a security model. This
toolkit puts a decision point in front of every tool call and evaluates the
full context before anything executes:

- **Caller and agent identity.** Permissions are the intersection of what the
  caller is allowed to do and what the agent is bound to. An agent can never
  widen a caller's access just because its own service account is broad.
- **Purpose binding.** Data approved for customer support is not approved for
  a marketing export, even when the same person asks. The stated purpose is
  checked against the resource being touched.
- **Data classification ceilings.** Roles carry a maximum classification.
  Restricted data does not move under an internal role, full stop.
- **Data transfer controls.** Sensitive data headed outside the trust
  boundary is redacted before it leaves, not logged after the fact.
- **Human approval gates.** Some tools always need a person. The gateway
  raises instead of executing.
- **Auditability.** Every decision, allow or block, is written to a hash
  chained append only log. If it is not in the log, it did not happen.

## Quick start

```python
from agent_governance import (
    ActionContext, AuditLog, DataClassification, Directory,
    Gateway, PolicyEngine, Role,
)

directory = Directory()
directory.add_role(Role(
    name="support_reader",
    tools={"lookup_customer"},
    resources={"db/customers/*"},
    max_classification="confidential",
))
directory.grant("alice", "support_reader")
directory.bind_agent("support-agent", "support_reader")

engine = PolicyEngine(
    directory,
    approved_purposes={"db/customers": {"customer_support"}},
    external_destinations={"partner-api"},
)
gateway = Gateway(engine, AuditLog())
gateway.register("lookup_customer", lambda customer_id: {"plan": "pro"})

result = gateway.call(ActionContext(
    caller_id="alice",
    agent_id="support-agent",
    purpose="customer_support",
    resource="db/customers/123",
    classification=DataClassification.INTERNAL,
    destination="internal-ui",
    tool="lookup_customer",
), customer_id="123")
```

## Design notes

Rules evaluate in a fixed order and the first match wins: identity, tool
permission, resource permission, classification, purpose, transfer, approval.
Every result names the rule that fired, so a blocked caller gets an
explanation, not a mystery.

## Tests

```bash
pip install -e . && pytest
```

## License

MIT
