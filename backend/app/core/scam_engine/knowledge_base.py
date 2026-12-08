"""
Offline Scam Intelligence Knowledge Base loader and multi-signal matcher.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from app.core.scam_engine.schemas import HeuristicFinding, SeverityType

KB_PATH = Path(__file__).with_name("knowledge_base.json")

_ABBREV_MAP: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bur\b", re.IGNORECASE), "your"),
    (re.compile(r"\bu\b", re.IGNORECASE), "you"),
    (re.compile(r"\b(?:pls|plz)\b", re.IGNORECASE), "please"),
    (re.compile(r"\bbcoz\b", re.IGNORECASE), "because"),
    (re.compile(r"\bpts\b", re.IGNORECASE), "points"),
    (re.compile(r"\bacct\b", re.IGNORECASE), "account"),
    (re.compile(r"\bdept\b", re.IGNORECASE), "department"),
    (re.compile(r"\btonite\b", re.IGNORECASE), "tonight"),
    (re.compile(r"\bmsg\b", re.IGNORECASE), "message"),
    (re.compile(r"\be-?kyc\b", re.IGNORECASE), "kyc"),
)


def _normalize_for_kb(text: str) -> str:
    norm = text
    for pat, repl in _ABBREV_MAP:
        norm = pat.sub(repl, norm)
    return norm


@dataclass(frozen=True)
class KnowledgeBaseMatch:
    """Structured match result from the Scam Intelligence Knowledge Base."""

    record_id: str
    category: str
    subcategory: str
    severity: SeverityType
    matched_indicators: list[str]
    explanation: str
    recommended_action: str


class _CompiledRecord:
    def __init__(self, raw: dict) -> None:
        self.id: str = raw["id"]
        self.category: str = raw["category"]
        self.subcategory: str = raw["subcategory"]
        self.severity: SeverityType = raw["severity"]
        self.explanation: str = raw["explanation"]
        self.recommended_action: str = raw["recommended_action"]
        self.required_combinations: list[list[str]] = raw["required_combinations"]
        self.indicators: dict[str, list[re.Pattern[str]]] = {
            group: [re.compile(p, re.IGNORECASE) for p in patterns]
            for group, patterns in raw["indicators"].items()
        }
        self.exclude_patterns: list[re.Pattern[str]] = [
            re.compile(p, re.IGNORECASE) for p in raw.get("exclude_patterns", [])
        ]


@lru_cache(maxsize=1)
def _load_compiled_records() -> tuple[_CompiledRecord, ...]:
    data = json.loads(KB_PATH.read_text(encoding="utf-8"))
    return tuple(_CompiledRecord(r) for r in data.get("records", []))


def get_knowledge_base_metadata() -> dict:
    """Return summary metadata about the loaded knowledge base."""
    records = _load_compiled_records()
    return {
        "record_count": len(records),
        "categories": sorted({r.category for r in records}),
    }


class ScamKnowledgeBaseMatcher:
    """Evaluates text against multi-signal patterns in knowledge_base.json."""

    def match(self, text: str) -> list[KnowledgeBaseMatch]:
        if not text or not text.strip():
            return []

        norm_text = _normalize_for_kb(text)
        clauses = [c.strip() for c in re.split(r"[!?\n]+|(?<!\d)\.(?!\d)", norm_text) if c.strip()]
        matches: list[KnowledgeBaseMatch] = []
        for record in _load_compiled_records():
            if record.exclude_patterns:
                active_clauses = [
                    c for c in clauses
                    if not any(pat.search(c) for pat in record.exclude_patterns)
                ]
                if not active_clauses:
                    continue
                eval_text = ". ".join(active_clauses)
            else:
                eval_text = norm_text

            matched_groups: dict[str, list[str]] = {}
            for group_name, patterns in record.indicators.items():
                hits: list[str] = []
                for pat in patterns:
                    m = pat.search(eval_text)
                    if m:
                        hits.append(m.group(0))
                if hits:
                    matched_groups[group_name] = hits

            satisfied = any(
                all(group in matched_groups for group in combo)
                for combo in record.required_combinations
            )
            if not satisfied:
                continue

            flat_indicators = list(
                dict.fromkeys(
                    hit for group_hits in matched_groups.values() for hit in group_hits
                )
            )
            matches.append(
                KnowledgeBaseMatch(
                    record_id=record.id,
                    category=record.category,
                    subcategory=record.subcategory,
                    severity=record.severity,
                    matched_indicators=flat_indicators,
                    explanation=record.explanation,
                    recommended_action=record.recommended_action,
                )
            )
        return matches

    def analyze(self, text: str) -> list[HeuristicFinding]:
        """Convert KB matches into HeuristicFinding objects."""
        findings: list[HeuristicFinding] = []
        for m in self.match(text):
            findings.append(
                HeuristicFinding(
                    code=m.record_id,
                    severity=m.severity,
                    description=(
                        f"[{m.category}] {m.explanation} "
                        f"Matched indicators: {', '.join(m.matched_indicators)}. "
                        f"Recommended action: {m.recommended_action}"
                    ),
                )
            )
        return findings
