from agent_governance import (
    ActionContext,
    AuditLog,
    DataClassification,
    Directory,
    Gateway,
    PolicyEngine,
    Redactor,
    Role,
    redact_text,
    redact_value,
)


def test_email_in_a_sentence():
    out = redact_text("reach alice at alice@example.com tomorrow")
    assert "alice@example.com" not in out
    assert out == "reach alice at *** tomorrow"


def test_ssn():
    assert redact_text("ssn 123-45-6789 on file") == "ssn *** on file"


def test_card_keeps_last_four():
    out = redact_text("card 4111 1111 1111 1111 charged")
    assert out == "card ***1111 charged"
    assert redact_text("card 4111111111111111") == "card ***1111"


def test_phone_variants():
    assert "***" in redact_text("call (425) 555-0134")
    assert "***" in redact_text("call +1 425-555-0134")
    # an order id is not a phone number
    assert redact_text("order 12345 shipped") == "order 12345 shipped"


def test_pasted_api_key():
    out = redact_text("key sk-abcdefgh12345678 leaked in the ticket")
    assert "sk-abcdefgh12345678" not in out


def test_nested_payload():
    payload = {
        "customer": {"email": "a@example.com", "plan": "pro"},
        "notes": ["call 425-555-0134 back", "nothing sensitive"],
        "count": 3,
    }
    out = redact_value(payload)
    assert out["customer"]["email"] == "***"
    assert out["customer"]["plan"] == "pro"
    assert out["notes"][0] == "call *** back"
    assert out["notes"][1] == "nothing sensitive"
    assert out["count"] == 3


def test_plain_text_untouched():
    text = "the customer renewed for another year"
    assert redact_text(text) == text


def test_custom_rule():
    redactor = Redactor()
    redactor.add_rule("ticket_ref", r"\bINC-\d{6}\b")
    assert redactor.redact_text("see INC-004213 for context") == "see *** for context"
    assert redactor.find("see INC-004213") == ["ticket_ref"]


def test_gateway_redact_catches_pii_in_free_text():
    directory = Directory()
    directory.add_role(
        Role(
            name="support_reader",
            tools={"lookup_customer"},
            resources={"db/customers/*"},
            max_classification="confidential",
        )
    )
    directory.grant("alice", "support_reader")
    directory.bind_agent("support-agent", "support_reader")
    engine = PolicyEngine(directory, external_destinations={"partner-api"})
    gateway = Gateway(engine, AuditLog())
    gateway.register(
        "lookup_customer",
        lambda: {"notes": "husband is bob@example.org, ssn 123-45-6789", "plan": "pro"},
    )
    out = gateway.call(
        ActionContext(
            caller_id="alice",
            agent_id="support-agent",
            purpose="customer_support",
            resource="db/customers/123",
            classification=DataClassification.CONFIDENTIAL,
            destination="partner-api",
            tool="lookup_customer",
        )
    )
    assert out["notes"] == "husband is ***, ssn ***"
    assert out["plan"] == "pro"


def test_find_reports_rule_names_only():
    redactor = Redactor()
    assert redactor.find("mail me at bob@example.org") == ["email"]
    assert redactor.find("nothing here") == []
