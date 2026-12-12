from test_audit_queries import log_with_traffic


def test_by_destination_returns_matching_records():
    records = log_with_traffic().by_destination("internal-ui")
    assert len(records) == 3
    assert all(r.destination == "internal-ui" for r in records)


def test_by_destination_unknown_is_empty():
    assert log_with_traffic().by_destination("partner.example") == []
