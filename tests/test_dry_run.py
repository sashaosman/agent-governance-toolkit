from agent_governance import Decision

from test_engine import ctx, make_engine

from agent_governance import AuditLog, Gateway


def make_gateway(calls, **gateway_kwargs):
    audit = AuditLog()
    gateway = Gateway(make_engine(), audit, **gateway_kwargs)
    gateway.register("lookup_customer", lambda **kw: calls.append(kw) or {"plan": "pro"})
    return gateway, audit


def test_preview_returns_the_decision_without_running_the_tool():
    calls = []
    gateway, audit = make_gateway(calls)

    result = gateway.preview(ctx())

    assert result.decision == Decision.ALLOW
    assert calls == []
    # a preview is not an event. it should not show up in the log
    assert audit.records() == []


def test_preview_reports_a_block_instead_of_raising():
    calls = []
    gateway, _ = make_gateway(calls)

    result = gateway.preview(ctx(purpose="marketing_export"))

    assert result.decision == Decision.BLOCK
    assert result.rule == "purpose_binding"
    assert calls == []


def test_preview_reports_an_approval_gate_instead_of_raising():
    from agent_governance import Directory, PolicyEngine, Role

    directory = Directory()
    directory.add_role(
        Role(
            name="support_admin",
            tools={"issue_refund"},
            resources={"db/customers/*"},
            max_classification="confidential",
        )
    )
    directory.grant("alice", "support_admin")
    directory.bind_agent("support-agent", "support_admin")
    engine = PolicyEngine(directory, approval_tools={"issue_refund"})
    gateway = Gateway(engine, AuditLog())
    calls = []
    gateway.register("issue_refund", lambda **kw: calls.append(kw))

    result = gateway.preview(ctx(tool="issue_refund"))

    assert result.decision == Decision.REQUIRE_APPROVAL
    assert calls == []


def test_call_with_dry_run_true_skips_execution():
    calls = []
    gateway, audit = make_gateway(calls)

    result = gateway.call(ctx(), dry_run=True, customer_id="123")

    assert result.decision == Decision.ALLOW
    assert calls == []
    assert audit.records() == []


def test_gateway_wide_dry_run_and_per_call_override():
    calls = []
    gateway, _ = make_gateway(calls, dry_run=True)

    gateway.call(ctx(), customer_id="123")
    assert calls == []

    # one real call is still possible without rebuilding the gateway
    out = gateway.call(ctx(), dry_run=False, customer_id="123")
    assert out == {"plan": "pro"}
    assert calls == [{"customer_id": "123"}]
