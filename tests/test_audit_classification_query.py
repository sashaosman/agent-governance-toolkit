from agent_governance import DataClassification

from test_audit_queries import log_with_traffic


def test_by_classification_returns_records_at_that_level():
    # the traffic fixture runs everything at internal
    records = log_with_traffic().by_classification(DataClassification.INTERNAL)
    assert len(records) == 3
    assert all(r.classification == "internal" for r in records)


def test_by_classification_accepts_the_plain_string():
    # scripts reading an export only have the string value
    audit = log_with_traffic()
    assert audit.by_classification("internal") == audit.by_classification(
        DataClassification.INTERNAL
    )


def test_by_classification_includes_a_blocked_attempt():
    records = log_with_traffic().by_classification("internal")
    assert any(r.decision == "block" for r in records)


def test_by_classification_unused_level_is_empty():
    assert log_with_traffic().by_classification(DataClassification.RESTRICTED) == []
    assert log_with_traffic().by_classification("no_such_level") == []
