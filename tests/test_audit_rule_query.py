from test_audit_queries import log_with_traffic


def test_by_rule_returns_the_records_that_rule_decided():
    records = log_with_traffic().by_rule("default_allow")
    assert len(records) == 2
    assert all(r.rule == "default_allow" for r in records)
    assert all(r.caller_id == "alice" for r in records)


def test_by_rule_includes_a_blocked_attempt():
    records = log_with_traffic().by_rule("identity")
    assert len(records) == 1
    assert records[0].caller_id == "bob"
    assert records[0].decision == "block"


def test_by_rule_unknown_rule_is_empty():
    assert log_with_traffic().by_rule("no_such_rule") == []


def test_by_rule_counts_line_up_with_summary():
    audit = log_with_traffic()
    by_rule = audit.summary()["by_rule"]
    for rule, count in by_rule.items():
        assert len(audit.by_rule(rule)) == count
