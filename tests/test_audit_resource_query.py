from test_audit_queries import log_with_traffic
from test_engine import ctx, make_engine

from agent_governance import AuditLog, Gateway


def test_by_resource_returns_every_record_for_that_resource():
    records = log_with_traffic().by_resource("db/customers/123")
    # alice once on the default resource, plus bob's blocked attempt
    assert len(records) == 2
    assert all(r.resource == "db/customers/123" for r in records)


def test_by_resource_includes_blocked_attempts():
    records = log_with_traffic().by_resource("db/customers/123")
    blocked = [r for r in records if r.decision == "block"]
    assert len(blocked) == 1
    assert blocked[0].caller_id == "bob"


def test_by_resource_narrows_to_the_other_resource():
    audit = AuditLog()
    gateway = Gateway(make_engine(), audit)
    gateway.register("lookup_customer", lambda: {"plan": "pro"})
    gateway.call(ctx())
    gateway.call(ctx(resource="db/customers/456"))
    records = audit.by_resource("db/customers/456")
    assert len(records) == 1
    assert records[0].resource == "db/customers/456"


def test_by_resource_unknown_resource_is_empty():
    assert log_with_traffic().by_resource("db/nope") == []
