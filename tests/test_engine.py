import pytest

from agent_governance import (
    ActionContext,
    AuditLog,
    BlockedError,
    DataClassification,
    Decision,
    Directory,
    Gateway,
    PolicyEngine,
    Role,
)


def make_engine() -> PolicyEngine:
    directory = Directory()
    directory.add_role(
        Role(
            name="support_reader",
            tools={"lookup_customer"},
            resources={"db/customers/*"},
            max_classification="confidential",
        )
    )
    directory.grant("alice", "support_reader")
    directory.bind_agent("support-agent", "support_reader")
    return PolicyEngine(
        directory,
        approved_purposes={"db/customers": {"customer_support"}},
        external_destinations={"partner-api"},
        approval_tools={"issue_refund"},
    )


def ctx(**overrides) -> ActionContext:
    base = dict(
        caller_id="alice",
        agent_id="support-agent",
        purpose="customer_support",
        resource="db/customers/123",
        classification=DataClassification.INTERNAL,
        destination="internal-ui",
        tool="lookup_customer",
    )
    base.update(overrides)
    return ActionContext(**base)


def test_allow_happy_path():
    assert make_engine().evaluate(ctx()).decision == Decision.ALLOW


def test_agent_cannot_exceed_caller_permissions():
    # Mallory has no role, so the agent acting for her gets nothing, even
    # though the agent itself is bound to the role.
    result = make_engine().evaluate(ctx(caller_id="mallory"))
    assert result.decision == Decision.BLOCK
    assert result.rule == "identity"


def test_purpose_binding_blocks_wrong_purpose():
    result = make_engine().evaluate(ctx(purpose="marketing_export"))
    assert result.decision == Decision.BLOCK
    assert result.rule == "purpose_binding"


def test_classification_ceiling():
    result = make_engine().evaluate(
        ctx(classification=DataClassification.RESTRICTED)
    )
    assert result.decision == Decision.BLOCK
    assert result.rule == "data_classification"


def test_external_transfer_of_sensitive_data_redacts():
    result = make_engine().evaluate(
        ctx(
            classification=DataClassification.CONFIDENTIAL,
            destination="partner-api",
        )
    )
    assert result.decision == Decision.REDACT


def test_gateway_blocks_and_audits():
    engine = make_engine()
    audit = AuditLog()
    gateway = Gateway(engine, audit)
    gateway.register("lookup_customer", lambda: {"email": "a@example.com"})

    with pytest.raises(BlockedError):
        gateway.call(ctx(purpose="marketing_export"))

    assert len(audit.records()) == 1
    assert audit.blocked()[0].rule == "purpose_binding"
    assert audit.verify_chain()


def test_gateway_redacts_sensitive_fields():
    engine = make_engine()
    audit = AuditLog()
    gateway = Gateway(engine, audit)
    gateway.register(
        "lookup_customer", lambda: {"email": "a@example.com", "plan": "pro"}
    )
    out = gateway.call(
        ctx(
            classification=DataClassification.CONFIDENTIAL,
            destination="partner-api",
        )
    )
    assert out["email"] == "***"
    assert out["plan"] == "pro"
