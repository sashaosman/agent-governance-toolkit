from datetime import datetime, timedelta, timezone

from agent_governance import AuditLog

from test_audit_queries import log_with_traffic


def window_around(records):
    # timestamps are strings on the record; parse the first and last and
    # pad a little either side so the window definitely covers them
    first = datetime.fromisoformat(records[0].timestamp)
    last = datetime.fromisoformat(records[-1].timestamp)
    return first - timedelta(seconds=5), last + timedelta(seconds=5)


def test_between_covers_everything_in_a_wide_window():
    audit = log_with_traffic()
    start, end = window_around(audit.records())
    assert len(audit.between(start, end)) == 3


def test_between_accepts_iso_strings():
    audit = log_with_traffic()
    start, end = window_around(audit.records())
    assert len(audit.between(start.isoformat(), end.isoformat())) == 3


def test_between_in_the_past_is_empty():
    audit = log_with_traffic()
    start = datetime(2020, 1, 1, tzinfo=timezone.utc)
    assert audit.between(start, start + timedelta(hours=1)) == []


def test_between_naive_datetimes_count_as_utc():
    audit = log_with_traffic()
    start, end = window_around(audit.records())
    naive = (start.replace(tzinfo=None), end.replace(tzinfo=None))
    assert len(audit.between(*naive)) == 3
