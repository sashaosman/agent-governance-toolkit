import pytest

from agent_governance import AuditLog, BlockedError, Gateway
from agent_governance.langchain_tools import GovernedTool

from test_engine import ctx, make_engine


class FakeTool:
    """The LangChain tool shape: a name, a description, invoke(input).

    No LangChain install needed; the adapter only relies on the shape.
    """

    name = "lookup_customer"
    description = "look up a customer"

    def __init__(self):
        self.calls = []

    def invoke(self, input):
        self.calls.append(input)
        return {"plan": "pro", "echo": input}


def governed(tool=None, **ctx_overrides):
    audit = AuditLog()
    gateway = Gateway(make_engine(), audit)
    tool = tool or FakeTool()
    return GovernedTool(gateway, tool, ctx(**ctx_overrides)), tool, audit


def test_allowed_call_runs_the_tool_and_is_audited():
    wrapper, tool, audit = governed()
    out = wrapper.invoke({"customer": "123"})
    assert out["plan"] == "pro"
    assert tool.calls == [{"customer": "123"}]
    assert len(audit.records()) == 1
    assert audit.records()[0].tool == "lookup_customer"


def test_blocked_call_never_reaches_the_tool():
    wrapper, tool, audit = governed(caller_id="bob")
    with pytest.raises(BlockedError):
        wrapper.invoke({"customer": "123"})
    assert tool.calls == []
    # the attempt is still a record, same as a direct gateway call
    assert len(audit.records()) == 1
    assert audit.records()[0].decision == "block"


def test_wrapper_keeps_the_langchain_shape():
    wrapper, _, _ = governed()
    assert wrapper.name == "lookup_customer"
    assert wrapper.description == "look up a customer"


def test_context_must_name_the_wrapped_tool():
    audit = AuditLog()
    gateway = Gateway(make_engine(), audit)
    with pytest.raises(ValueError):
        GovernedTool(gateway, FakeTool(), ctx(tool="other_tool"))
