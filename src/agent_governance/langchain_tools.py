"""Governance in front of LangChain tools.

LangChain (https://github.com/langchain-ai/langchain, MIT License)
tools all share one shape: a ``name`` and an ``invoke(input)`` method.
That shape is all this adapter needs, so it never imports LangChain:
wrap a tool once, and every call through the wrapper is evaluated by
the gateway first, written to the audit log, and only runs when the
decision allows it. A blocked call raises BlockedError and the tool
never runs, which is the whole point of putting governance in the
execution path instead of in a prompt.

    from agent_governance.langchain_tools import GovernedTool

    governed = GovernedTool(gateway, search_tool, ctx)
    governed.invoke({"query": "acme contract"})

The context is fixed per wrapper: one caller, one agent, one tool.
Build one wrapper per tool, with the ActionContext that describes
who is asking and why. With the ``langchain`` extra installed the
wrapper also satisfies LangChain's Runnable interface shape (name
plus invoke), so it can sit where the raw tool sat.
"""

from __future__ import annotations

from .context import ActionContext
from .gateway import Gateway


class GovernedTool:
    """A LangChain style tool whose calls go through the gateway."""

    def __init__(self, gateway: Gateway, tool, context: ActionContext) -> None:
        if getattr(tool, "name", None) != context.tool:
            raise ValueError(
                f"context names tool {context.tool!r} but the tool is "
                f"{getattr(tool, 'name', None)!r}; the audit record has "
                "to name the tool that actually ran"
            )
        self._gateway = gateway
        self._tool = tool
        self._context = context
        gateway.register(tool.name, self._run)

    @property
    def name(self) -> str:
        return self._tool.name

    @property
    def description(self) -> str:
        return getattr(self._tool, "description", "")

    def _run(self, _input=None):
        return self._tool.invoke(_input)

    def invoke(self, input):
        """Call the tool through the gateway.

        The argument name mirrors LangChain's Runnable interface.
        Policy is evaluated and the attempt is audited either way;
        BlockedError and ApprovalRequired propagate to the caller,
        same as a direct gateway call.
        """
        return self._gateway.call(self._context, _input=input)
