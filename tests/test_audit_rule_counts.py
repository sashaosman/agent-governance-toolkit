from test_audit_queries import log_with_traffic

from agent_governance import AuditLog


def test_counts_by_rule_groups_decisions():
    counts = log_with_traffic().counts_by_rule()
    assert counts
    for decisions in counts.values():
        assert decisions


def test_counts_by_rule_empty_log():
    assert AuditLog().counts_by_rule() == {}


def test_counts_by_rule_lines_up_with_by_rule_and_summary():
    audit = log_with_traffic()
    counts = audit.counts_by_rule()
    for rule, decisions in counts.items():
        assert sum(decisions.values()) == len(audit.by_rule(rule))
    assert sum(sum(d.values()) for d in counts.values()) == audit.summary()["total"]


def test_counts_by_rule_sorts_both_levels():
    counts = log_with_traffic().counts_by_rule()
    assert list(counts) == sorted(counts)
    for inner in counts.values():
        assert list(inner) == sorted(inner)
