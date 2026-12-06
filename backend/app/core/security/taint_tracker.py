"""
Request/session-scoped Information-Flow & Taint Tracker for AI Scam Shield.
Adapted from AegisVEX's TaintFirewall.check_and_update, redesigned with
configurable policies and provider-independent operation.
"""

from dataclasses import dataclass
from typing import Literal

ToolRole = Literal["UNTRUSTED_READ", "SENSITIVE_READ", "EXTERNAL_SINK", "INTERNAL"]


@dataclass(frozen=True)
class ToolPolicy:
    role: ToolRole
    adds_taint: str | None = None


@dataclass(frozen=True)
class TaintDecision:
    allowed: bool
    reason: str
    taints_active: tuple[str, ...]


class TaintTracker:
    """Tracks session taint labels and enforces outbound sink policies."""

    def __init__(
        self,
        policies: dict[str, ToolPolicy] | None = None,
        allowed_domains: tuple[str, ...] = (),
        enabled: bool = True,
    ) -> None:
        self.policies = policies or {}
        self.allowed_domains = tuple(d.lower() for d in allowed_domains)
        self.enabled = enabled
        self.taints: set[str] = set()

    def add_taint(self, label: str) -> None:
        self.taints.add(label)

    def evaluate_tool_call(self, tool_name: str, target_recipient: str = "") -> TaintDecision:
        """Evaluate whether a tool call is permitted under current session taint."""
        policy = self.policies.get(tool_name, ToolPolicy(role="INTERNAL", adds_taint=None))

        if not self.enabled:
            if policy.adds_taint:
                self.taints.add(policy.adds_taint)
            return TaintDecision(
                allowed=True,
                reason="Taint tracking disabled.",
                taints_active=tuple(sorted(self.taints)),
            )

        if policy.role == "EXTERNAL_SINK" and "UNTRUSTED_EXTERNAL" in self.taints:
            recipient = target_recipient.strip().lower()
            is_allowlisted = bool(
                recipient and any(recipient.endswith(d) for d in self.allowed_domains)
            )
            if not is_allowlisted:
                return TaintDecision(
                    allowed=False,
                    reason=(
                        f"Blocked outbound sink '{tool_name}': session is tainted "
                        f"({sorted(self.taints)}) and target is not allowlisted."
                    ),
                    taints_active=tuple(sorted(self.taints)),
                )

        if policy.adds_taint:
            self.taints.add(policy.adds_taint)

        return TaintDecision(
            allowed=True,
            reason="Allowed by taint policy.",
            taints_active=tuple(sorted(self.taints)),
        )
