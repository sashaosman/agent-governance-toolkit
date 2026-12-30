from test_audit_queries import log_with_traffic


def test_by_caller_and_tool_returns_that_callers_tool_calls():
    records = log_with_traffic().by_caller_and_tool("alice", "lookup_customer")
    assert len(records) == 2
    assert all(r.caller_id == "alice" and r.tool == "lookup_customer" for r in records)


def test_by_caller_and_tool_includes_blocked():
    records = log_with_traffic().by_caller_and_tool("bob", "lookup_customer")
    assert len(records) == 1
    assert records[0].decision == "block"


def test_by_caller_and_tool_misses_cleanly():
    audit = log_with_traffic()
    assert audit.by_caller_and_tool("alice", "issue_refund") == []
    assert audit.by_caller_and_tool("nobody", "lookup_customer") == []
