from test_audit_queries import log_with_traffic


def test_counts_by_tool_groups_decisions():
    counts = log_with_traffic().counts_by_tool()
    # the fixture runs everything through lookup_customer: two
    # allows for alice, one block for bob
    assert counts == {"lookup_customer": {"allow": 2, "block": 1}}


def test_counts_by_tool_empty_log():
    from agent_governance import AuditLog

    assert AuditLog().counts_by_tool() == {}


def test_counts_by_tool_keys_sorted():
    counts = log_with_traffic().counts_by_tool()
    assert list(counts) == sorted(counts)
    for inner in counts.values():
        assert list(inner) == sorted(inner)
