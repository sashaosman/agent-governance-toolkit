from test_audit_queries import log_with_traffic

from agent_governance.context import Decision


def test_by_decision_returns_the_allowed_records():
    records = log_with_traffic().by_decision("allow")
    assert len(records) == 2
    assert all(r.decision == "allow" for r in records)


def test_by_decision_includes_blocked_attempts_when_asked():
    records = log_with_traffic().by_decision("block")
    assert len(records) == 1
    assert records[0].caller_id == "bob"


def test_by_decision_accepts_the_enum():
    audit = log_with_traffic()
    assert audit.by_decision(Decision.BLOCK) == audit.by_decision("block")


def test_by_decision_unknown_decision_is_empty():
    assert log_with_traffic().by_decision("explode") == []
