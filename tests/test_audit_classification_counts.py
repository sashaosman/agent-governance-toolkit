from test_audit_queries import log_with_traffic

from agent_governance import AuditLog


def test_counts_by_classification_groups_decisions():
    counts = log_with_traffic().counts_by_classification()
    # the fixture runs everything at internal, bob's try included
    assert counts == {"internal": {"allow": 2, "block": 1}}


def test_counts_by_classification_empty_log():
    assert AuditLog().counts_by_classification() == {}


def test_counts_by_classification_lines_up_with_by_classification():
    audit = log_with_traffic()
    counts = audit.counts_by_classification()
    for level, decisions in counts.items():
        assert sum(decisions.values()) == len(audit.by_classification(level))


def test_counts_by_classification_sorts_both_levels():
    counts = log_with_traffic().counts_by_classification()
    assert list(counts) == sorted(counts)
    for inner in counts.values():
        assert list(inner) == sorted(inner)
