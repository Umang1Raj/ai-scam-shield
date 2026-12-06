"""
Unified Risk Assessment Engine for AI Scam Shield.
Combines deterministic heuristic findings with AI analysis into a
0-100 risk score, verdict, evidence list, and recommended actions.
"""

from app.core.ai.base import AIAnalysisOutput
from app.core.scam_engine.schemas import (
    HeuristicFinding,
    RedactionSummary,
    ScamAnalysisResult,
    VerdictType,
)


class RiskAssessmentEngine:
    """Synthesizes deterministic security signals and AI output."""

    @staticmethod
    def compute_score(ai_score: int, findings: list[HeuristicFinding]) -> int:
        boost = 0
        high_count = 0
        for f in findings:
            if f.severity == "high":
                boost += 15
                high_count += 1
            elif f.severity == "medium":
                boost += 7
            else:
                boost += 3

        floor = 75 if high_count >= 2 else (45 if high_count == 1 else 0)
        return min(100, max(floor, ai_score, ai_score + boost // 2))

    @staticmethod
    def score_to_verdict(score: int) -> VerdictType:
        if score >= 70:
            return "scam"
        if score >= 35:
            return "suspicious"
        return "safe"

    def assess(
        self,
        ai_output: AIAnalysisOutput,
        findings: list[HeuristicFinding],
        redaction: RedactionSummary,
        provider_used: str,
    ) -> ScamAnalysisResult:
        unified_score = self.compute_score(ai_output.risk_score, findings)
        verdict = self.score_to_verdict(unified_score)
        evidence = list(
            dict.fromkeys([*ai_output.evidence, *[f.description for f in findings]])
        )
        actions = list(ai_output.recommended_actions)
        if not actions and verdict != "safe":
            actions.append("Exercise caution and verify the sender through an official channel.")

        return ScamAnalysisResult(
            verdict=verdict,
            risk_score=unified_score,
            summary=ai_output.summary,
            evidence=evidence,
            recommended_actions=actions,
            heuristic_findings=findings,
            redactions=redaction,
            provider_used=provider_used,
        )

    def assess_deterministic(
        self,
        findings: list[HeuristicFinding],
        redaction: RedactionSummary,
    ) -> ScamAnalysisResult:
        """Assess risk using deterministic heuristics only (no external AI)."""
        score = self.compute_score(0, findings)
        verdict = self.score_to_verdict(score)
        evidence = list(dict.fromkeys(f.description for f in findings))

        if verdict == "scam":
            summary = "High-risk scam indicators detected by deterministic security rules."
            actions = [
                "Do not click any links, reply, or share credentials/OTP.",
                "Block the sender and report the message.",
            ]
        elif verdict == "suspicious":
            summary = "Suspicious indicators detected by deterministic security rules."
            actions = [
                "Exercise caution and verify the sender through an official channel.",
                "Do not share sensitive information or send payments.",
            ]
        else:
            summary = "No high-risk deterministic scam indicators were detected."
            actions = [
                "Remain cautious with unexpected requests or unfamiliar links.",
            ]

        return ScamAnalysisResult(
            verdict=verdict,
            risk_score=score,
            summary=summary,
            evidence=evidence,
            recommended_actions=actions,
            heuristic_findings=findings,
            redactions=redaction,
            provider_used="deterministic-only",
        )
