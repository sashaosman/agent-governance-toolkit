from test_audit_queries import log_with_traffic


def test_counts_by_agent_groups_decisions():
    counts = log_with_traffic().counts_by_agent()
    # the fixture runs everything through the support agent: two
    # allows for alice, one block for bob
    assert counts == {"support-agent": {"allow": 2, "block": 1}}


def test_counts_by_agent_empty_log():
    from agent_governance import AuditLog

    assert AuditLog().counts_by_agent() == {}


def test_counts_by_agent_keys_sorted():
    counts = log_with_traffic().counts_by_agent()
    assert list(counts) == sorted(counts)
    for inner in counts.values():
        assert list(inner) == sorted(inner)
