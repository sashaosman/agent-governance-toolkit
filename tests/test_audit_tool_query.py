from test_audit_queries import log_with_traffic


def test_by_tool_returns_only_that_tool():
    records = log_with_traffic().by_tool("lookup_customer")
    assert len(records) == 3
    assert all(r.tool == "lookup_customer" for r in records)


def test_by_tool_includes_blocked_attempts():
    records = log_with_traffic().by_tool("lookup_customer")
    assert any(r.decision == "block" for r in records)


def test_by_tool_unknown_tool_is_empty():
    assert log_with_traffic().by_tool("issue_refund") == []
