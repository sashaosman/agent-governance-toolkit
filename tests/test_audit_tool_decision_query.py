from test_audit_queries import log_with_traffic

from agent_governance.context import Decision


def test_by_tool_and_decision_returns_allowed_for_tool():
    records = log_with_traffic().by_tool_and_decision("lookup_customer", "allow")
    assert len(records) == 2
    assert all(r.tool == "lookup_customer" and r.decision == "allow" for r in records)


def test_by_tool_and_decision_includes_blocked():
    records = log_with_traffic().by_tool_and_decision("lookup_customer", "block")
    assert len(records) == 1
    assert records[0].caller_id == "bob"


def test_by_tool_and_decision_accepts_enum_and_misses_cleanly():
    audit = log_with_traffic()
    assert audit.by_tool_and_decision("lookup_customer", Decision.BLOCK) == audit.by_tool_and_decision("lookup_customer", "block")
    assert audit.by_tool_and_decision("no-such-tool", "allow") == []
