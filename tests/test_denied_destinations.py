from agent_governance import DataClassification, Decision, parse_policy

from test_engine import ctx, make_engine


def engine_with_denied():
    engine = make_engine()
    engine.denied_destinations = {"blocked-vendor"}
    return engine


def test_denied_destination_blocks_public_data_too():
    # the whole point of the deny list: classification does not save it.
    # even a public payload to a cut off vendor is a block, not a redact.
    result = engine_with_denied().evaluate(
        ctx(classification=DataClassification.PUBLIC, destination="blocked-vendor")
    )
    assert result.decision == Decision.BLOCK
    assert result.rule == "destination_denied"


def test_denied_beats_external_redact():
    # partner-api is external, so sensitive data there would normally just
    # redact. once it lands on the deny list it should block instead.
    engine = make_engine()
    engine.denied_destinations = {"partner-api"}
    result = engine.evaluate(
        ctx(
            classification=DataClassification.CONFIDENTIAL,
            destination="partner-api",
        )
    )
    assert result.decision == Decision.BLOCK
    assert result.rule == "destination_denied"


def test_other_destinations_unaffected():
    result = engine_with_denied().evaluate(ctx(destination="internal-ui"))
    assert result.decision == Decision.ALLOW


def test_denied_destinations_load_from_yaml():
    policy = parse_policy(
        """
roles:
  - name: support_reader
    tools: [lookup_customer]
    resources: ["db/customers/*"]
    max_classification: confidential
callers:
  alice: [support_reader]
agents:
  support-agent: [support_reader]
denied_destinations: [blocked-vendor]
"""
    )
    assert policy.denied_destinations == {"blocked-vendor"}
    result = policy.engine().evaluate(ctx(destination="blocked-vendor"))
    assert result.decision == Decision.BLOCK
