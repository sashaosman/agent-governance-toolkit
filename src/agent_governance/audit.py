"""Append only audit log for governance decisions.

Every evaluation, allowed or not, gets one record. If it is not in the log,
it did not happen; that is the standard auditors actually hold you to.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from .context import ActionContext, PolicyResult


def _as_utc(value):
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value


@dataclass
class AuditRecord:
    timestamp: str
    caller_id: str
    agent_id: str
    purpose: str
    resource: str
    classification: str
    destination: str
    tool: str
    decision: str
    rule: str
    reason: str
    prev_hash: str
    record_hash: str


class AuditLog:
    """Hash chained, append only. Tampering with a past record breaks every
    hash after it, which makes quiet edits visible.
    """

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []

    def append(self, ctx: ActionContext, result: PolicyResult) -> AuditRecord:
        prev_hash = self._records[-1].record_hash if self._records else "GENESIS"
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "caller_id": ctx.caller_id,
            "agent_id": ctx.agent_id,
            "purpose": ctx.purpose,
            "resource": ctx.resource,
            "classification": ctx.classification.value,
            "destination": ctx.destination,
            "tool": ctx.tool,
            "decision": result.decision.value,
            "rule": result.rule,
            "reason": result.reason,
            "prev_hash": prev_hash,
        }
        record_hash = hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode()
        ).hexdigest()
        record = AuditRecord(**payload, record_hash=record_hash)
        self._records.append(record)
        return record

    def verify_chain(self) -> bool:
        prev = "GENESIS"
        for record in self._records:
            if record.prev_hash != prev:
                return False
            payload = asdict(record)
            expected = payload.pop("record_hash")
            payload.pop("prev_hash")
            payload["prev_hash"] = prev
            digest = hashlib.sha256(
                json.dumps(payload, sort_keys=True).encode()
            ).hexdigest()
            if digest != expected:
                return False
            prev = record.record_hash
        return True

    def records(self) -> list[AuditRecord]:
        return list(self._records)

    def export_json(self, path: str, records: list[AuditRecord] | None = None) -> int:
        """Write records out as a JSON array, hashes and all.

        Auditors and SIEM tools do not want to import this package just
        to read a log. The rows are plain dicts in AuditRecord field
        order, so ``AuditRecord(**row)`` rebuilds them unchanged and
        verify_chain style checks can run offline against the export.
        Returns how many records were written.
        """
        from pathlib import Path

        rows = self._records if records is None else records
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps([asdict(r) for r in rows], indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        return len(rows)

    @classmethod
    def from_json(cls, path: str) -> "AuditLog":
        """Load a log back from an export_json file, checking the chain.

        A log you cannot reload is a log you cannot hand to anyone.
        Rows are rebuilt as AuditRecords and the hash chain is verified
        before the log is returned; a tampered export raises ValueError
        instead of quietly becoming the record.
        """
        from pathlib import Path

        rows = json.loads(Path(path).read_text(encoding="utf-8"))
        log = cls()
        log._records = [AuditRecord(**row) for row in rows]
        if not log.verify_chain():
            raise ValueError("audit export failed hash chain verification")
        return log

    def blocked(self) -> list[AuditRecord]:
        return [r for r in self._records if r.decision == "block"]

    def by_caller(self, caller_id: str) -> list[AuditRecord]:
        """Everything one caller asked an agent to do, in order.

        This is the first question in most reviews: show me what this
        person actually got the agent to do. Before this you had to scan
        the full record list by hand.
        """
        return [r for r in self._records if r.caller_id == caller_id]

    def by_agent(self, agent_id: str) -> list[AuditRecord]:
        """Everything one agent did, whoever was driving it."""
        return [r for r in self._records if r.agent_id == agent_id]

    def by_caller_and_agent(
        self, caller_id: str, agent_id: str
    ) -> list[AuditRecord]:
        return [
            r
            for r in self._records
            if r.caller_id == caller_id and r.agent_id == agent_id
        ]

    def by_agent_and_decision(self, agent_id: str, decision) -> list[AuditRecord]:
        """One agent's records that landed one way.

        by_agent shows everything an agent did and by_decision shows
        everything that landed one way, but a review usually wants
        the overlap: what did this agent get blocked on. Doing that
        by hand means filtering one list against the other in every
        script. Accepts the Decision enum or its string value, like
        by_decision. In log order, blocked attempts included.
        """
        from .context import Decision

        wanted = decision.value if isinstance(decision, Decision) else decision
        return [
            r
            for r in self._records
            if r.agent_id == agent_id and r.decision == wanted
        ]

    def by_caller_and_decision(self, caller_id: str, decision) -> list[AuditRecord]:
        """One caller's records that landed one way.

        The mirror of by_agent_and_decision, from the caller's side:
        what did alice get blocked on, across every agent she went
        through. Accepts the Decision enum or its string value, like
        by_decision. In log order, blocked attempts included.
        """
        from .context import Decision

        wanted = decision.value if isinstance(decision, Decision) else decision
        return [
            r
            for r in self._records
            if r.caller_id == caller_id and r.decision == wanted
        ]

    def by_tool_and_decision(self, tool: str, decision) -> list[AuditRecord]:
        """One tool's records that landed one way.

        The tool side of by_caller_and_decision: when a tool starts
        getting blocked a lot, this is the list to read, not the
        whole by_tool output with the allowed calls mixed in.
        Accepts the Decision enum or its string value, like
        by_decision. In log order, blocked attempts included.
        """
        from .context import Decision

        wanted = decision.value if isinstance(decision, Decision) else decision
        return [
            r
            for r in self._records
            if r.tool == tool and r.decision == wanted
        ]

    def by_caller_and_tool(self, caller_id: str, tool: str) -> list[AuditRecord]:
        """One caller's records through one tool.

        by_caller shows everything a caller did and by_tool shows
        everyone who used a tool, but a review usually wants the
        overlap: what did alice actually run through lookup_customer.
        In log order, blocked attempts included like the other
        combined queries.
        """
        return [
            r
            for r in self._records
            if r.caller_id == caller_id and r.tool == tool
        ]

    def by_agent_and_tool(self, agent_id: str, tool: str) -> list[AuditRecord]:
        """One agent's records through one tool.

        The agent side of by_caller_and_tool: when one agent leans
        on one tool much harder than the others, this is the list
        to read, whoever was driving it. In log order, blocked
        attempts included like the other combined queries.
        """
        return [
            r
            for r in self._records
            if r.agent_id == agent_id and r.tool == tool
        ]

    def by_caller_and_destination(
        self, caller_id: str, destination: str
    ) -> list[AuditRecord]:
        """One caller's records headed to one destination.

        by_caller shows everything a caller did and by_destination
        shows everyone who sent somewhere, but a partner review
        usually wants the overlap: what did alice actually send to
        this one place. In log order, blocked attempts included
        like the other combined queries.
        """
        return [
            r
            for r in self._records
            if r.caller_id == caller_id and r.destination == destination
        ]

    def by_destination(self, destination: str) -> list[AuditRecord]:
        """Everything sent, or tried, to one destination.

        When a partner says they received data they should not have,
        this is the list you pull first. Exact match, in log order,
        blocked attempts included for the same reason as by_caller.
        """
        return [r for r in self._records if r.destination == destination]

    def by_tool(self, tool: str) -> list[AuditRecord]:
        """Everything done, or tried, through one tool.

        Caller, agent and destination each answer one side of a
        review. Tool is the fourth: when a tool turns out to be
        riskier than anyone thought, this is the list of everywhere
        it already ran. Exact match, in log order, blocked attempts
        included for the same reason as by_caller.
        """
        return [r for r in self._records if r.tool == tool]

    def by_purpose(self, purpose: str) -> list[AuditRecord]:
        """Everything done, or tried, under one purpose.

        counts_by_purpose says how the traffic under a purpose is
        landing. This is the records behind that number: when a
        purpose starts hitting blocks, these are the calls to read,
        in log order, blocked attempts included like the other
        queries.
        """
        return [r for r in self._records if r.purpose == purpose]

    def by_resource(self, resource: str) -> list[AuditRecord]:
        """Everything that touched one resource, whoever asked.

        The resource side of by_caller: when one record looks wrong,
        or a customer asks what an agent saw in their file, this is
        the list, across callers and agents, in log order. Exact
        match, blocked attempts included like the other queries.
        """
        return [r for r in self._records if r.resource == resource]

    def by_decision(self, decision) -> list[AuditRecord]:
        """Everything that landed one way, whichever rule decided it.

        The queries so far cut by who, which agent, which tool, what
        purpose and where the data went. Decision is the outcome cut:
        show me everything that got blocked, or everything that needed
        approval, in log order. Accepts the Decision enum or its plain
        string value, since scripts reading an export only have the
        string.
        """
        from .context import Decision

        wanted = decision.value if isinstance(decision, Decision) else decision
        return [r for r in self._records if r.decision == wanted]

    def by_rule(self, rule: str) -> list[AuditRecord]:
        """Everything one rule decided, whatever the outcome was.

        by_decision cuts by how calls landed. This cuts by why: when
        a rule starts firing more than anyone expected, or a review
        asks what a rule has actually caught, these are the records
        to read. Summary counts by rule already, this is the list
        behind that count, in log order, blocked attempts included
        like the other queries.
        """
        return [r for r in self._records if r.rule == rule]

    def by_classification(self, classification) -> list[AuditRecord]:
        """Everything that touched data at one classification level.

        The other queries cut by who, which tool and where the data
        went. Classification is the sensitivity cut: when a review
        asks what an agent did with restricted data, or whether
        confidential data ever left through a given path, these are
        the records to read. Accepts the DataClassification enum or
        its plain string value, like by_decision, since scripts
        reading an export only have the string. In log order,
        blocked attempts included like the other queries.
        """
        from .context import DataClassification

        wanted = (
            classification.value
            if isinstance(classification, DataClassification)
            else classification
        )
        return [r for r in self._records if r.classification == wanted]

    def between(self, start, end) -> list[AuditRecord]:
        """Records in a time window, inclusive on both ends.

        Same question as the caller queries, but from the clock: what
        happened during the incident, between the deploy and the page.
        Accepts datetimes or ISO strings; naive datetimes count as UTC,
        which is how the timestamps are stored.
        """
        lo = _as_utc(start)
        hi = _as_utc(end)
        return [r for r in self._records if lo <= _as_utc(r.timestamp) <= hi]

    def _counts_by(self, field: str) -> dict:
        """Decision counts split out per value of one record field.

        Every counts_by_* below is this one walk with a different
        field: tally decisions per field value, then sort at both
        levels so two runs diff cleanly. The public methods keep
        their own names and docstrings because callers and reviews
        ask for them by name.
        """
        per_value: dict[str, dict[str, int]] = {}
        for record in self._records:
            bucket = per_value.setdefault(getattr(record, field), {})
            bucket[record.decision] = bucket.get(record.decision, 0) + 1
        return {
            value: dict(sorted(counts.items()))
            for value, counts in sorted(per_value.items())
        }

    def counts_by_caller(self) -> dict:
        """Decision counts split out per caller.

        summary() says how much got blocked overall. This says who is
        hitting the blocks, which is usually the more useful number in
        a review: one caller retrying against a rule looks very
        different from everyone hitting it once. Sorted at both levels
        so two runs diff cleanly.
        """
        return self._counts_by("caller_id")

    def counts_by_destination(self) -> dict:
        """Decision counts split out per destination.

        counts_by_caller answers who is driving the traffic. This is
        the other end of the same question: where is the data going,
        and how much of what heads to one place gets blocked or
        redacted on the way. That is usually the number a partner
        review asks for first. Sorted at both levels, same as the
        caller version, so exports diff cleanly.
        """
        return self._counts_by("destination")

    def counts_by_agent(self) -> dict:
        """Decision counts split out per agent.

        Callers and destinations are the two ends people ask about
        first, but when one agent starts getting blocked a lot more
        than the others, the interesting question is which agent it
        is: a misconfigured agent and a caller pushing against a rule
        look identical in the overall totals. Sorted at both levels,
        same as counts_by_caller, so exports diff cleanly.
        """
        return self._counts_by("agent_id")

    def counts_by_tool(self) -> dict:
        """Decision counts split out per tool.

        Caller, agent and destination counts each cover one side of
        the traffic. Tool is the fourth side: when one tool accounts
        for most of the blocks, that points at the tool's grants or
        at what callers feed it, not at any single caller. Sorted at
        both levels, same as counts_by_caller, so exports diff
        cleanly.
        """
        return self._counts_by("tool")

    def counts_by_purpose(self) -> dict:
        """Decision counts split out per purpose.

        The other counts split by who, which agent, which tool and
        where the data went. Purpose is the remaining axis, and in a
        governance review it is often the first one: is the traffic
        under one approved purpose behaving, while another purpose
        keeps hitting blocks. Sorted at both levels, same as the
        rest, so exports diff cleanly.
        """
        return self._counts_by("purpose")

    def counts_by_resource(self) -> dict:
        """Decision counts split out per resource.

        The counts so far split by who asked, which agent, which tool,
        what purpose and where the data went. Resource is the thing
        being touched, and it is the cut a customer question lands on:
        how much traffic hit this one record, and how much of it got
        blocked. Sorted at both levels, same as the rest, so exports
        diff cleanly.
        """
        return self._counts_by("resource")

    def counts_by_rule(self) -> dict:
        """Decision counts split out per rule.

        summary() already totals by rule, but it flattens the
        decisions away: a rule that mostly allows and sometimes
        blocks looks the same there as one that only blocks. This
        keeps the split, so a review can see how each rule is
        actually landing. Sorted at both levels, same as the rest,
        so exports diff cleanly.
        """
        return self._counts_by("rule")

    def counts_by_classification(self) -> dict:
        """Decision counts split out per classification level.

        by_classification gives the records at one level. This is
        the shape across all of them: how much restricted traffic
        there is next to the public stuff, and how much of each
        level gets blocked or held for approval. That split is
        usually what a data review asks for first. Sorted at both
        levels, same as the rest, so exports diff cleanly.
        """
        return self._counts_by("classification")

    def summary(self) -> dict:
        """Counts by decision and by rule, for a quick health check.

        Review meetings do not want the whole log, they want the shape
        of it: how much got blocked, and which rule is doing the work.
        Keys are sorted so two summaries diff cleanly.
        """
        by_decision: dict[str, int] = {}
        by_rule: dict[str, int] = {}
        for record in self._records:
            by_decision[record.decision] = by_decision.get(record.decision, 0) + 1
            by_rule[record.rule] = by_rule.get(record.rule, 0) + 1
        return {
            "total": len(self._records),
            "by_decision": dict(sorted(by_decision.items())),
            "by_rule": dict(sorted(by_rule.items())),
        }
