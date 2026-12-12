"""Redaction rules for data leaving the trust boundary.

The engine decides *whether* a result has to be redacted. This module is
the *how*: it knows what common PII actually looks like inside strings and
nested payloads, so a value gets masked even when the field name gives
nothing away. A field called "notes" with an SSN in the middle of a
sentence is the normal case in support data, not the edge case.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MASK = "***"


@dataclass(frozen=True)
class RedactionRule:
    name: str
    pattern: re.Pattern
    # group 1, when present, is kept (handy for keeping a card's last four)
    keep_group: int | None = None

    def apply(self, text: str) -> str:
        def _sub(match: re.Match) -> str:
            if self.keep_group is not None and match.group(self.keep_group):
                return f"{MASK}{match.group(self.keep_group)}"
            return MASK

        return self.pattern.sub(_sub, text)


# Order matters a bit: cards before phone numbers, because a card number
# with spaces can otherwise match the phone pattern in pieces.
DEFAULT_RULES: tuple[RedactionRule, ...] = (
    RedactionRule(
        "email",
        re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    ),
    RedactionRule(
        "ssn",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    ),
    RedactionRule(
        "credit_card",
        re.compile(r"\b(?:\d[ -]?){12}(\d{4})\b"),
        keep_group=1,
    ),
    RedactionRule(
        "phone",
        re.compile(r"(?<!\d)(?:\+1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}(?!\d)"),
    ),
    RedactionRule(
        "api_key",
        # sk-..., ghp_..., AKIA... style bearer secrets that end up pasted
        # into tickets and prompts more often than anyone admits
        re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"),
    ),
)


class Redactor:
    """Applies a set of rules to strings, dicts, and lists, recursively."""

    def __init__(self, rules: tuple[RedactionRule, ...] | list[RedactionRule] | None = None) -> None:
        self.rules = list(rules) if rules is not None else list(DEFAULT_RULES)

    def add_rule(self, name: str, pattern: str) -> None:
        self.rules.append(RedactionRule(name, re.compile(pattern)))

    def redact_text(self, text: str) -> str:
        out = text
        for rule in self.rules:
            out = rule.apply(out)
        return out

    def redact_value(self, value):
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return {k: self.redact_value(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact_value(v) for v in value]
        if isinstance(value, tuple):
            return tuple(self.redact_value(v) for v in value)
        return value

    def find(self, text: str) -> list[str]:
        """Names of the rules that would fire on this text. Useful for
        logging *that* redaction happened without logging the value."""
        return [rule.name for rule in self.rules if rule.pattern.search(text)]

    def report(self, value) -> dict[str, int]:
        """Counts of how many values each rule would mask, no values kept.

        A gateway call that redacts should be able to say "two emails
        and a card went out masked" in its log line. Saying which rule
        fired how many times is safe; keeping the matched text around
        to build that sentence would defeat the point.
        """
        counts: dict[str, int] = {}

        def walk(item) -> None:
            if isinstance(item, str):
                for rule in self.rules:
                    hits = len(rule.pattern.findall(item))
                    if hits:
                        counts[rule.name] = counts.get(rule.name, 0) + hits
            elif isinstance(item, dict):
                for v in item.values():
                    walk(v)
            elif isinstance(item, (list, tuple)):
                for v in item:
                    walk(v)

        walk(value)
        return dict(sorted(counts.items()))

    def redact_with_report(self, value):
        """Redacted value plus its report, for callers that log both."""
        return self.redact_value(value), self.report(value)


_default = Redactor()


def redact_text(text: str) -> str:
    return _default.redact_text(text)


def redact_value(value):
    return _default.redact_value(value)


def redaction_report(value) -> dict[str, int]:
    return _default.report(value)
