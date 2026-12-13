from test_audit_queries import log_with_traffic


def test_counts_by_destination_groups_decisions():
    counts = log_with_traffic().counts_by_destination()
    # all three records in the fixture went to the default destination,
    # two allowed for alice and one blocked for bob
    assert counts == {"internal-ui": {"allow": 2, "block": 1}}


def test_counts_by_destination_empty_log():
    from agent_governance import AuditLog

    assert AuditLog().counts_by_destination() == {}


def test_counts_by_destination_keys_sorted():
    counts = log_with_traffic().counts_by_destination()
    assert list(counts) == sorted(counts)
    for inner in counts.values():
        assert list(inner) == sorted(inner)
