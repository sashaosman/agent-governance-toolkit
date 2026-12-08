from agent_governance import AuditLog, Gateway

from test_engine import ctx, make_engine


def log_with_traffic() -> AuditLog:
    audit = AuditLog()
    gateway = Gateway(make_engine(), audit)
    gateway.register("lookup_customer", lambda: {"plan": "pro"})
    # alice through the support agent, twice
    gateway.call(ctx())
    gateway.call(ctx(resource="db/customers/456"))
    # bob has no grant in make_engine's directory, so this one blocks,
    # but a blocked attempt is still a record and should still show up
    try:
        gateway.call(ctx(caller_id="bob"))
    except Exception:
        pass
    return audit


def test_by_caller_returns_only_that_caller():
    records = log_with_traffic().by_caller("alice")
    assert len(records) == 2
    assert all(r.caller_id == "alice" for r in records)


def test_by_caller_includes_blocked_attempts():
    records = log_with_traffic().by_caller("bob")
    assert len(records) == 1
    assert records[0].decision == "block"


def test_by_agent():
    records = log_with_traffic().by_agent("support-agent")
    assert len(records) == 3


def test_by_agent_unknown_agent_is_empty():
    assert log_with_traffic().by_agent("nope") == []


def test_by_caller_and_agent_narrows_both_ways():
    audit = log_with_traffic()
    assert len(audit.by_caller_and_agent("alice", "support-agent")) == 2
    assert audit.by_caller_and_agent("alice", "other-agent") == []
