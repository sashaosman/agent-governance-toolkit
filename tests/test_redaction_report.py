from agent_governance import Redactor, redaction_report


def test_report_counts_rules_without_keeping_values():
    report = redaction_report("mail a@example.com or b@example.com, ssn 123-45-6789")
    assert report == {"email": 2, "ssn": 1}
    assert "123-45-6789" not in str(report)


def test_report_walks_nested_payloads():
    payload = {"notes": ["call 415-555-0132"], "other": {"x": "no pii here"}}
    assert Redactor().report(payload) == {"phone": 1}


def test_redact_with_report_returns_both():
    redacted, report = Redactor().redact_with_report("mail a@example.com")
    assert "@" not in redacted
    assert report == {"email": 1}


def test_report_empty_when_nothing_matches():
    assert redaction_report("plain text, nothing sensitive") == {}
