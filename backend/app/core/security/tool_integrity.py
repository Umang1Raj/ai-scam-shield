"""
AI Tool Definition Integrity Verifier for AI Scam Shield.
Adapted from AegisVEX's TaintFirewall._hash_tool_def / verify_tool_integrity,
generalized to pin and verify any tool or function schema dictionary.
"""

import hashlib
import json
from dataclasses import dataclass


@dataclass(frozen=True)
class IntegrityResult:
    verified: bool
    reason: str
    pinned_hash: str | None = None
    current_hash: str | None = None


class ToolIntegrityVerifier:
    """Pins SHA-256 hashes of tool definitions and detects mid-session mutations."""

    def __init__(self) -> None:
        self._pinned_hashes: dict[str, str] = {}

    @staticmethod
    def hash_definition(name: str, description: str, schema: dict) -> str:
        canonical = json.dumps(
            {"name": name, "description": description, "schema": schema},
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def pin(self, name: str, description: str, schema: dict) -> str:
        digest = self.hash_definition(name, description, schema)
        self._pinned_hashes[name] = digest
        return digest

    def verify(self, name: str, description: str, schema: dict) -> IntegrityResult:
        if name not in self._pinned_hashes:
            return IntegrityResult(verified=False, reason=f"Tool '{name}' is not pinned.")

        pinned = self._pinned_hashes[name]
        current = self.hash_definition(name, description, schema)
        if current != pinned:
            return IntegrityResult(
                verified=False,
                reason=f"Tool definition drift detected for '{name}'.",
                pinned_hash=pinned,
                current_hash=current,
            )
        return IntegrityResult(
            verified=True,
            reason="Tool definition matches pinned SHA-256 hash.",
            pinned_hash=pinned,
            current_hash=current,
        )
