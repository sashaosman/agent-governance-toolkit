from test_audit_queries import log_with_traffic

from agent_governance.context import Decision


def test_by_caller_and_decision_returns_allowed_for_caller():
    records = log_with_traffic().by_caller_and_decision("alice", "allow")
    assert len(records) == 2
    assert all(r.caller_id == "alice" and r.decision == "allow" for r in records)


def test_by_caller_and_decision_includes_blocked():
    records = log_with_traffic().by_caller_and_decision("bob", "block")
    assert len(records) == 1
    assert records[0].agent_id == "support-agent"


def test_by_caller_and_decision_accepts_enum_and_misses_cleanly():
    audit = log_with_traffic()
    assert audit.by_caller_and_decision("bob", Decision.BLOCK) == audit.by_caller_and_decision("bob", "block")
    assert audit.by_caller_and_decision("alice", "block") == []
