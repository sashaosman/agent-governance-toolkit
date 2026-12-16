from test_audit_queries import log_with_traffic
from test_engine import ctx, make_engine

from agent_governance import AuditLog, Gateway


def test_by_purpose_returns_that_purposes_records():
    records = log_with_traffic().by_purpose("customer_support")
    assert len(records) == 3
    assert all(r.purpose == "customer_support" for r in records)


def test_by_purpose_includes_blocked_attempts():
    audit = AuditLog()
    gateway = Gateway(make_engine(), audit)
    gateway.register("lookup_customer", lambda: {"plan": "pro"})
    gateway.call(ctx())
    try:
        gateway.call(ctx(purpose="marketing_export"))
    except Exception:
        pass
    records = audit.by_purpose("marketing_export")
    assert len(records) == 1
    assert records[0].decision == "block"


def test_by_purpose_unknown_purpose_is_empty():
    assert log_with_traffic().by_purpose("nope") == []
