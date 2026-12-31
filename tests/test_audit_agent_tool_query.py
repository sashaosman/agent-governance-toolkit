from test_audit_queries import log_with_traffic


def test_by_agent_and_tool_returns_that_agents_tool_calls():
    records = log_with_traffic().by_agent_and_tool("support-agent", "lookup_customer")
    assert len(records) == 3
    assert all(r.agent_id == "support-agent" and r.tool == "lookup_customer" for r in records)


def test_by_agent_and_tool_includes_blocked():
    records = log_with_traffic().by_agent_and_tool("support-agent", "lookup_customer")
    assert any(r.decision == "block" for r in records)


def test_by_agent_and_tool_misses_cleanly():
    audit = log_with_traffic()
    assert audit.by_agent_and_tool("support-agent", "issue_refund") == []
    assert audit.by_agent_and_tool("nope", "lookup_customer") == []
