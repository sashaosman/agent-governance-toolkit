from pathlib import Path

import pytest

from agent_governance import (
    ActionContext,
    DataClassification,
    Decision,
    PolicyError,
    load_policy,
    parse_policy,
)

EXAMPLE = Path(__file__).parent.parent / "examples" / "policies.yaml"

VALID = """
roles:
  - name: support_reader
    tools: [lookup_customer]
    resources: ["db/customers/*"]
    max_classification: confidential
callers:
  alice: [support_reader]
agents:
  support-agent: [support_reader]
approved_purposes:
  db/customers: [customer_support]
external_destinations: [partner-api]
approval_tools: [issue_refund]
"""


def ctx(**overrides) -> ActionContext:
    base = dict(
        caller_id="alice",
        agent_id="support-agent",
        purpose="customer_support",
        resource="db/customers/123",
        classification=DataClassification.INTERNAL,
        destination="internal-ui",
        tool="lookup_customer",
    )
    base.update(overrides)
    return ActionContext(**base)


def test_valid_policy_loads_and_enforces():
    engine = parse_policy(VALID).engine()
    assert engine.evaluate(ctx()).decision == Decision.ALLOW
    blocked = engine.evaluate(ctx(purpose="marketing_export"))
    assert blocked.decision == Decision.BLOCK
    assert blocked.rule == "purpose_binding"


def test_example_file_loads():
    engine = load_policy(EXAMPLE).engine()
    assert engine.evaluate(ctx()).decision == Decision.ALLOW
    # Bob is a billing operator; refunds always need a human.
    refund = ctx(caller_id="bob", purpose="billing", tool="issue_refund")
    assert engine.evaluate(refund).decision == Decision.REQUIRE_APPROVAL


def test_role_defaults_to_internal_ceiling():
    policy = parse_policy(
        """
roles:
  - name: reader
    tools: [run_report]
    resources: ["db/reports/*"]
callers:
  carol: [reader]
agents:
  reporting-agent: [reader]
"""
    )
    role = policy.directory.role("reader")
    assert role is not None
    assert role.max_classification == "internal"
    report = ActionContext(
        caller_id="carol",
        agent_id="reporting-agent",
        purpose="reporting",
        resource="db/reports/q3",
        classification=DataClassification.CONFIDENTIAL,
        destination="internal-ui",
        tool="run_report",
    )
    result = policy.engine().evaluate(report)
    assert result.decision == Decision.BLOCK
    assert result.rule == "data_classification"


def test_optional_sections_default_to_empty():
    policy = parse_policy("roles: []\n")
    assert policy.approved_purposes == {}
    assert policy.external_destinations == set()
    assert policy.approval_tools == set()


def test_malformed_yaml_raises_policy_error():
    with pytest.raises(PolicyError):
        parse_policy("roles: [unclosed\n")


def test_role_without_name_raises_policy_error():
    with pytest.raises(PolicyError, match="missing a 'name'"):
        parse_policy("roles:\n  - tools: [lookup_customer]\n")


def test_unknown_role_reference_raises_policy_error():
    with pytest.raises(PolicyError, match="unknown role"):
        parse_policy("roles: []\ncallers:\n  alice: [ghost]\n")


def test_invalid_classification_raises_policy_error():
    with pytest.raises(PolicyError, match="max_classification"):
        parse_policy("roles:\n  - name: r\n    max_classification: secret\n")


def test_unknown_top_level_key_raises_policy_error():
    with pytest.raises(PolicyError, match="Unknown top level keys"):
        parse_policy("roles: []\nsurprise: true\n")


def test_missing_file_raises_policy_error(tmp_path):
    with pytest.raises(PolicyError, match="Cannot read policy file"):
        load_policy(tmp_path / "nope.yaml")
