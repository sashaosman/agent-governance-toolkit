from agent_governance import DataClassification, Decision
from agent_governance.engine import destination_matches

from test_engine import ctx, make_engine


def test_trailing_wildcard_covers_vendor_regions():
    engine = make_engine()
    engine.external_destinations = {"partner-*"}
    result = engine.evaluate(
        ctx(classification=DataClassification.CONFIDENTIAL, destination="partner-eu")
    )
    assert result.decision == Decision.REDACT


def test_subdomain_wildcard_matches_host_but_not_bare_domain():
    assert destination_matches("api.partner.example", {"*.partner.example"})
    assert not destination_matches("partner.example", {"*.partner.example"})
    assert not destination_matches("partner.example.evil.test", {"*.partner.example"})


def test_wildcard_denied_entry_blocks_public_data():
    engine = make_engine()
    engine.denied_destinations = {"*.blocked.example"}
    result = engine.evaluate(
        ctx(classification=DataClassification.PUBLIC, destination="api.blocked.example")
    )
    assert result.decision == Decision.BLOCK
    assert result.rule == "destination_denied"


def test_exact_match_still_works_and_near_misses_do_not():
    assert destination_matches("partner-api", {"partner-api"})
    assert not destination_matches("partner-api-2", {"partner-api"})
    engine = make_engine()
    engine.external_destinations = {"partner-*"}
    result = engine.evaluate(ctx(destination="internal-ui"))
    assert result.decision == Decision.ALLOW
