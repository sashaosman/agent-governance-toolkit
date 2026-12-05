# The decision model

Every tool call an agent makes goes through one decision point, and that
decision point answers exactly one question: given everything known about
this action, should it run, and if so, in what form?

This document is the model behind `PolicyEngine.evaluate`. It is written
for the person who has to explain a blocked call to a caller, an auditor,
or their own future self at 2am.

## The inputs

A decision is a function of the `ActionContext` and nothing else:

| input | question it answers |
| --- | --- |
| `caller_id` | who is asking, in human terms |
| `agent_id` | which agent is acting on their behalf |
| `purpose` | why, stated up front, not inferred after the fact |
| `resource` | what is being touched |
| `classification` | how sensitive the data is |
| `destination` | where the result is going |
| `tool` | what would actually execute |

If a fact is not in the context, the engine cannot use it. That is a
feature: it keeps "the model seemed trustworthy" out of the decision.

## The outcomes

Four decisions, no more:

- **allow** — the call runs as requested.
- **block** — the call does not run. Blocks are final for this context;
  retrying the same call gets the same answer.
- **redact** — the call runs, but the result is masked before it crosses
  to the destination. Redaction is a property of the transfer, not the
  data: the same result going to an internal destination is not redacted.
- **require_approval** — a human decides. The gateway raises instead of
  executing, so approval cannot be skipped by a caller that ignores the
  return value.

## Rule order, and why it is fixed

Rules evaluate in this order and the first match wins:

1. **identity** — caller and agent must share at least one role. This is
   the rule that stops an agent's broad service account from becoming the
   caller's permissions. It runs first because nothing else matters if
   the pairing itself is not legitimate.
2. **tool_permission** — an effective role must grant the tool.
3. **resource_permission** — an effective role must grant the resource.
4. **data_classification** — the data must sit at or under the strictest
   ceiling across the effective roles.
5. **purpose_binding** — the stated purpose must be approved for the
   resource. Purpose is checked after access on purpose: "you may read
   this, but not for that" is a different conversation from "you may not
   read this at all", and the reason string should say which one happened.
6. **data_transfer** — confidential or restricted data headed to an
   external destination is redacted, not blocked. The work is usually
   legitimate; the exposure is the problem.
7. **human_approval** — tools on the approval list stop here, after every
   other check has passed, so a human is never asked to approve something
   policy would have blocked anyway.

Fixed order means every decision has one explanation, and the explanation
is stable: the same context always names the same rule. The moment rule
order becomes dynamic, audit reviews turn into archaeology.

## What the model deliberately does not do

- **No risk scores.** A score no one can reproduce cannot be appealed,
  and blocked callers deserve an appealable reason.
- **No learning from past decisions.** Policy changes go through review
  like any other code change. A decision engine that quietly drifts is
  worse than a strict one.
- **No partial allows.** A call either runs under a named decision or it
  does not run. "Mostly allowed" is how restricted data ends up in a
  marketing export.

## Auditing

Every evaluation, including allows, is appended to the hash chained audit
log with the rule that fired and the reason. The log entry is the unit an
auditor samples: context in, decision out, rule named. If a decision
cannot be reconstructed from its log entry, that is a bug in the log, not
a detail to wave away.
