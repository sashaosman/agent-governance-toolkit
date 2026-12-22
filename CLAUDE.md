# Agent Governance Toolkit

Policy enforcement in the execution path for enterprise AI agents: a decision point in front of every tool call.

## Commands (verified)
```bash
pip install -e ".[dev]"     # Python >=3.10, only runtime dep is PyYAML
python -m pytest -q         # 88 tests, no network, no services
python -m pytest -q tests/test_policy.py
```
Pytest is configured in `pyproject.toml` (`pythonpath = ["src"]`), so tests also run from a fresh clone without installing, as long as pytest and PyYAML exist.

## Layout
- `src/agent_governance/context.py` core types: ActionContext, DataClassification, Decision, PolicyResult
- `engine.py` PolicyEngine. Rules run in a fixed order, first match wins. Do not reorder rules casually; decisions name the rule that fired and tests pin this.
- `gateway.py` enforcement point. Tools are called through Gateway, never directly. ApprovalRequired / BlockedError.
- `policy.py` YAML policy loading, fails loudly on unknown keys. Example: `examples/policies.yaml`
- `rbac.py` caller and agent permission intersection. An agent never widens caller access.
- `redaction.py` PII masking inside strings and nested payloads, not just by field name.
- `audit.py` append only decision log. `explain.py` plain text decision explanations.
- `docs/decision-model.md` read this before changing engine semantics.

## Conventions
- Python, src layout, `from __future__ import annotations`, dataclasses over dicts at boundaries.
- No new runtime dependency without a reason in the PR/commit text. Tests are plain pytest functions, no fixtures framework, no network.
- Module docstrings explain why, not what. Keep that voice. Short, concrete, no marketing.
- Every behaviour change gets a test in `tests/`, named for the behaviour.
- Do not edit `*.egg-info/`, `__pycache__/`, `.pytest_cache/`. They are build output.

## Watch out
- Purpose binding, classification ceilings and transfer controls are security semantics. A change that makes a test pass by allowing more is usually wrong.
