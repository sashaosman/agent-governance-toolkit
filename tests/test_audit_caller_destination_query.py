from test_audit_queries import log_with_traffic


def test_by_caller_and_destination_returns_that_pair():
    records = log_with_traffic().by_caller_and_destination("alice", "internal-ui")
    assert len(records) == 2
    assert all(
        r.caller_id == "alice" and r.destination == "internal-ui" for r in records
    )


def test_by_caller_and_destination_includes_blocked():
    records = log_with_traffic().by_caller_and_destination("bob", "internal-ui")
    assert len(records) == 1
    assert records[0].decision == "block"


def test_by_caller_and_destination_misses_cleanly():
    audit = log_with_traffic()
    assert audit.by_caller_and_destination("alice", "partner-api") == []
    assert audit.by_caller_and_destination("nope", "internal-ui") == []
