from test_audit_queries import log_with_traffic
from test_engine import ctx, make_engine

from agent_governance import AuditLog, Gateway


def test_counts_by_purpose_groups_decisions():
    counts = log_with_traffic().counts_by_purpose()
    # every call in the fixture runs under customer_support: two
    # allows for alice, one block for bob
    assert counts == {"customer_support": {"allow": 2, "block": 1}}


def test_counts_by_purpose_empty_log():
    assert AuditLog().counts_by_purpose() == {}


def test_counts_by_purpose_splits_purposes_and_sorts():
    audit = AuditLog()
    gateway = Gateway(make_engine(), audit)
    gateway.register("lookup_customer", lambda: {"plan": "pro"})
    gateway.call(ctx())
    # a purpose the resource is not approved for blocks, but the
    # blocked attempt is still a record under that purpose
    try:
        gateway.call(ctx(purpose="marketing_export"))
    except Exception:
        pass
    counts = audit.counts_by_purpose()
    assert counts == {
        "customer_support": {"allow": 1},
        "marketing_export": {"block": 1},
    }
    assert list(counts) == sorted(counts)
    for inner in counts.values():
        assert list(inner) == sorted(inner)
