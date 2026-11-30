"""Role based access control for agent identities.

The mistake this prevents: an agent runs with a broad service account, and
every caller who can reach the agent silently inherits those permissions.
Permissions belong to the caller and the purpose, not to the agent binary.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Role:
    name: str
    tools: set[str] = field(default_factory=set)
    resources: set[str] = field(default_factory=set)
    max_classification: str = "internal"


@dataclass
class Directory:
    """Maps callers to roles and agents to the roles they may act under."""

    roles: dict[str, Role] = field(default_factory=dict)
    caller_roles: dict[str, set[str]] = field(default_factory=dict)
    agent_roles: dict[str, set[str]] = field(default_factory=dict)

    def add_role(self, role: Role) -> None:
        self.roles[role.name] = role

    def grant(self, caller_id: str, role_name: str) -> None:
        self.caller_roles.setdefault(caller_id, set()).add(role_name)

    def bind_agent(self, agent_id: str, role_name: str) -> None:
        self.agent_roles.setdefault(agent_id, set()).add(role_name)

    def effective_roles(self, caller_id: str, agent_id: str) -> set[str]:
        """Intersection: an action is only in scope when both the caller and
        the agent are entitled to the role. Neither side can widen the other.
        """
        return self.caller_roles.get(caller_id, set()) & self.agent_roles.get(
            agent_id, set()
        )

    def role(self, name: str) -> Role | None:
        return self.roles.get(name)
