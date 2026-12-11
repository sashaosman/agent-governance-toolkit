from test_audit_queries import log_with_traffic


def test_counts_split_by_caller_and_decision():
    counts = log_with_traffic().counts_by_caller()
    # alice got two calls through, bob's one attempt blocked
    assert counts["alice"] == {"allow": 2}
    assert counts["bob"] == {"block": 1}


def test_counts_keys_come_out_sorted():
    counts = log_with_traffic().counts_by_caller()
    assert list(counts) == sorted(counts)


def test_counts_on_empty_log():
    from agent_governance import AuditLog

    assert AuditLog().counts_by_caller() == {}
