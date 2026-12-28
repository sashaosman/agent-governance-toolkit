from test_audit_queries import log_with_traffic

from agent_governance.context import Decision


def test_by_agent_and_decision_returns_allowed_for_agent():
    records = log_with_traffic().by_agent_and_decision("support-agent", "allow")
    assert len(records) == 2
    assert all(r.agent_id == "support-agent" and r.decision == "allow" for r in records)


def test_by_agent_and_decision_includes_blocked():
    records = log_with_traffic().by_agent_and_decision("support-agent", "block")
    assert len(records) == 1
    assert records[0].caller_id == "bob"


def test_by_agent_and_decision_accepts_enum_and_misses_cleanly():
    audit = log_with_traffic()
    assert audit.by_agent_and_decision("support-agent", Decision.BLOCK) == audit.by_agent_and_decision("support-agent", "block")
    assert audit.by_agent_and_decision("other-agent", "allow") == []
