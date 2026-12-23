from test_audit_queries import log_with_traffic

from agent_governance import AuditLog


def test_counts_by_resource_groups_decisions():
    counts = log_with_traffic().counts_by_resource()
    # alice hits 123 and 456, bob's blocked try is on 123 again
    assert counts == {
        "db/customers/123": {"allow": 1, "block": 1},
        "db/customers/456": {"allow": 1},
    }


def test_counts_by_resource_empty_log():
    assert AuditLog().counts_by_resource() == {}


def test_counts_by_resource_sorts_both_levels():
    counts = log_with_traffic().counts_by_resource()
    assert list(counts) == sorted(counts)
    for inner in counts.values():
        assert list(inner) == sorted(inner)
