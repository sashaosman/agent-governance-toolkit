"""Load governance policy from a YAML file.

Defining roles and grants in code is fine for a demo and painful in
production. Policy belongs in a document a security team can review in a
pull request, diff between environments, and hand to an auditor. This
module parses that document into the same Directory and PolicyEngine
settings the rest of the toolkit uses, and it fails loudly on anything it
does not understand: a policy file that silently drops a rule is worse
than one that refuses to load.

Format:

    roles:
      - name: support_reader
        tools: [lookup_customer]
        resources: ["db/customers/*"]
        max_classification: confidential   # optional, defaults to internal

    callers:
      alice: [support_reader]
    agents:
      support-agent: [support_reader]

    approved_purposes:
      db/customers: [customer_support]

    external_destinations: [partner-api]
    denied_destinations: [blocked-vendor]
    approval_tools: [issue_refund]
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .context import DataClassification
from .engine import PolicyEngine
from .rbac import Directory, Role


class PolicyError(ValueError):
    """A policy file could not be parsed or failed validation."""


@dataclass
class Policy:
    """A loaded policy: a directory plus the engine level settings."""

    directory: Directory
    approved_purposes: dict[str, set[str]] = field(default_factory=dict)
    external_destinations: set[str] = field(default_factory=set)
    approval_tools: set[str] = field(default_factory=set)
    denied_destinations: set[str] = field(default_factory=set)

    def engine(self) -> PolicyEngine:
        return PolicyEngine(
            self.directory,
            approved_purposes=self.approved_purposes,
            external_destinations=self.external_destinations,
            approval_tools=self.approval_tools,
            denied_destinations=self.denied_destinations,
        )


_TOP_LEVEL_KEYS = {
    "roles",
    "callers",
    "agents",
    "approved_purposes",
    "external_destinations",
    "denied_destinations",
    "approval_tools",
}

_ROLE_KEYS = {"name", "tools", "resources", "max_classification"}


def load_policy(path: str | Path) -> Policy:
    """Read and parse a YAML policy file."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"Cannot read policy file {path}: {exc}") from exc
    return parse_policy(text)


def parse_policy(text: str) -> Policy:
    """Parse a YAML policy document from a string."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"Invalid YAML: {exc}") from exc

    if doc is None:
        raise PolicyError("Policy document is empty.")
    if not isinstance(doc, dict):
        raise PolicyError("Policy document must be a mapping at the top level.")

    unknown = set(doc) - _TOP_LEVEL_KEYS
    if unknown:
        raise PolicyError(f"Unknown top level keys: {sorted(unknown)}.")

    directory = Directory()
    for role in _parse_roles(doc.get("roles") or []):
        directory.add_role(role)

    for caller_id, role_names in _parse_bindings(doc, "callers").items():
        for role_name in role_names:
            _require_role(directory, role_name, f"callers.{caller_id}")
            directory.grant(caller_id, role_name)
    for agent_id, role_names in _parse_bindings(doc, "agents").items():
        for role_name in role_names:
            _require_role(directory, role_name, f"agents.{agent_id}")
            directory.bind_agent(agent_id, role_name)

    return Policy(
        directory=directory,
        approved_purposes=_parse_purposes(doc.get("approved_purposes") or {}),
        external_destinations=set(
            _string_list(doc.get("external_destinations") or [], "external_destinations")
        ),
        approval_tools=set(
            _string_list(doc.get("approval_tools") or [], "approval_tools")
        ),
        denied_destinations=set(
            _string_list(doc.get("denied_destinations") or [], "denied_destinations")
        ),
    )


def _parse_roles(raw: object) -> list[Role]:
    if not isinstance(raw, list):
        raise PolicyError("'roles' must be a list.")
    roles = []
    for i, entry in enumerate(raw):
        where = f"roles[{i}]"
        if not isinstance(entry, dict):
            raise PolicyError(f"{where} must be a mapping.")
        unknown = set(entry) - _ROLE_KEYS
        if unknown:
            raise PolicyError(f"{where} has unknown keys: {sorted(unknown)}.")
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            raise PolicyError(f"{where} is missing a 'name'.")
        classification = entry.get("max_classification", "internal")
        try:
            DataClassification(classification)
        except ValueError:
            valid = [c.value for c in DataClassification]
            raise PolicyError(
                f"{where}.max_classification must be one of {valid}, "
                f"got {classification!r}."
            ) from None
        roles.append(
            Role(
                name=name,
                tools=set(_string_list(entry.get("tools") or [], f"{where}.tools")),
                resources=set(
                    _string_list(entry.get("resources") or [], f"{where}.resources")
                ),
                max_classification=classification,
            )
        )
    return roles


def _parse_bindings(doc: dict, key: str) -> dict[str, list[str]]:
    raw = doc.get(key) or {}
    if not isinstance(raw, dict):
        raise PolicyError(f"'{key}' must be a mapping of id to role names.")
    return {
        str(owner): _string_list(names, f"{key}.{owner}")
        for owner, names in raw.items()
    }


def _parse_purposes(raw: object) -> dict[str, set[str]]:
    if not isinstance(raw, dict):
        raise PolicyError(
            "'approved_purposes' must be a mapping of resource prefix to purposes."
        )
    return {
        str(prefix): set(_string_list(purposes, f"approved_purposes.{prefix}"))
        for prefix, purposes in raw.items()
    }


def _require_role(directory: Directory, role_name: str, where: str) -> None:
    if directory.role(role_name) is None:
        raise PolicyError(f"{where} references unknown role '{role_name}'.")


def _string_list(value: object, where: str) -> list[str]:
    if not isinstance(value, list) or not all(
        isinstance(item, str) for item in value
    ):
        raise PolicyError(f"'{where}' must be a list of strings.")
    return list(value)
