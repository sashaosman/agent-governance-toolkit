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

## Policy files

Roles and grants do not have to live in code. A YAML policy file keeps
them in one reviewable document:

```yaml
roles:
  - name: support_reader
    tools: [lookup_customer]
    resources: ["db/customers/*"]
    max_classification: confidential   # optional, defaults to internal

callers:
  alice: [support_reader]
agents:
  support-agent: [support_reader]

approved_purposes:
  db/customers: [customer_support]

external_destinations: [partner-api]
approval_tools: [issue_refund]
```

```python
from agent_governance import load_policy

engine = load_policy("policies.yaml").engine()
```

A full example ships in `examples/policies.yaml`. Loading is strict on
purpose: malformed YAML, a role with no name, an unknown classification,
or a grant pointing at a role that does not exist all raise `PolicyError`
instead of silently dropping a rule.

## Dry runs and explanations

Trying a policy change against real calls is a bad way to learn it is too
strict. `gateway.preview(ctx)` evaluates a call without executing anything
and without writing to the audit log, and returns the decision instead of
raising, so blocks and approval gates can be inspected as data. A gateway
built with `dry_run=True` previews everything; a single call can opt in or
out with `gateway.call(ctx, dry_run=True)`.

Decisions also explain themselves in plain text, for the person whose
request just got blocked:

```python
from agent_governance import explain

explain(result, ctx)
# 'Blocked: alice asked support-agent to run lookup_customer on
#  db/customers/123 for marketing_export, sending the result to
#  internal-ui. Purpose ... is not approved ...'
```

## Redaction

When a decision comes back REDACT, the gateway masks the result by value,
not just by field name. The redactor knows the shapes of the usual PII:
emails, SSNs, card numbers (last four kept, it is how support verifies a
card), phone numbers, and pasted API keys, and it walks nested dicts and
lists. Fields named like secrets are still masked wholesale.

```python
from agent_governance import redact_text

redact_text("reach alice at alice@example.com, ssn 123-45-6789")
# 'reach alice at ***, ssn ***'
```

Custom rules are one line: `Redactor().add_rule("ticket_ref", r"\bINC-\d{6}\b")`.

## Integrations

**LangChain** (https://github.com/langchain-ai/langchain, MIT License).
LangChain tools share one shape, a `name` and an `invoke(input)`
method, and `agent_governance.langchain_tools.GovernedTool` wraps any
tool with that shape so every call is policy checked and audited
through the gateway before the tool runs. The adapter never imports
LangChain, so it works with a real LangChain tool or any object with
the same shape; install the `langchain` extra
(`pip install agent-governance-toolkit[langchain]`) when you want
LangChain's own tool classes alongside it. No LangChain code is
copied or vendored here.

## Design notes

Rules evaluate in a fixed order and the first match wins: identity, tool
permission, resource permission, classification, purpose, transfer, approval.
Every result names the rule that fired, so a blocked caller gets an
explanation, not a mystery. The full model, including why the order is
fixed and what the engine deliberately refuses to do, is in
[docs/decision-model.md](docs/decision-model.md).

## Tests

```bash
pip install -e . && pytest
```

## License

MIT
