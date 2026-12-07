from agent_governance import DataClassification, explain

from test_engine import ctx, make_engine


def test_explain_a_block_names_the_request_and_the_reason():
    context = ctx(purpose="marketing_export")
    text = explain(make_engine().evaluate(context), context)

    assert text.startswith("Blocked:")
    assert "lookup_customer" in text
    assert "db/customers/123" in text
    assert "marketing_export" in text
    # the engine's own words carry the actual reason
    assert "not approved" in text


def test_explain_an_allow_reads_as_an_allow():
    context = ctx()
    text = explain(make_engine().evaluate(context), context)
    assert text.startswith("Allowed:")
    assert "alice" in text and "support-agent" in text


def test_explain_a_redact_says_data_gets_masked():
    context = ctx(
        classification=DataClassification.CONFIDENTIAL,
        destination="partner-api",
    )
    text = explain(make_engine().evaluate(context), context)
    assert text.startswith("Allowed, with sensitive data masked")
    assert "partner-api" in text
