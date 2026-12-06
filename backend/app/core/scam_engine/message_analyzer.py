"""
Deterministic heuristic analyzer for SMS, email, and general messages.
"""

import re
from app.core.scam_engine.context_analyzer import ContextAnalyzer
from app.core.scam_engine.impersonation_detector import ImpersonationDetector
from app.core.scam_engine.schemas import HeuristicFinding

URL_EXTRACT_RE = re.compile(
    r"(?:https?|ftp)://[^\s<>\"']+|javascript:[^\s<>\"']+",
    re.IGNORECASE,
)

URGENCY_PATTERNS = re.compile(
    r"\b(urgent|immediately|act now|suspended|locked|verify within|24 hours|final warning)\b",
    re.IGNORECASE,
)
CREDENTIAL_HARVEST_PATTERNS = re.compile(
    r"\b(otp|one-time password|pin|cvv|ssn|social security|wire transfer|seed phrase|"
    r"(?:send|share|provide|update|confirm|enter|reply\s+with|verify|need)\s+(?:your\s+)?bank\s+account)\b",
    re.IGNORECASE,
)
LURE_PATTERNS = re.compile(
    r"\b(congratulations|you won|claim your prize|lottery|inheritance|gift card|crypto giveaway)\b",
    re.IGNORECASE,
)


class MessageHeuristicAnalyzer:
    """Extracts deterministic social-engineering signals and embedded URLs."""

    def extract_urls(self, text: str) -> list[str]:
        return URL_EXTRACT_RE.findall(text)

    def analyze(self, text: str) -> list[HeuristicFinding]:
        findings: list[HeuristicFinding] = []

        if URGENCY_PATTERNS.search(text):
            findings.append(
                HeuristicFinding(
                    code="URGENCY_TACTIC",
                    severity="medium",
                    description="Message uses high-urgency or account-suspension language.",
                )
            )

        if CREDENTIAL_HARVEST_PATTERNS.search(text):
            findings.append(
                HeuristicFinding(
                    code="CREDENTIAL_OR_PAYMENT_REQUEST",
                    severity="high",
                    description="Message requests sensitive credentials, OTPs, or payment details.",
                )
            )

        if LURE_PATTERNS.search(text):
            findings.append(
                HeuristicFinding(
                    code="PRIZE_OR_FINANCIAL_LURE",
                    severity="medium",
                    description="Message contains common prize, lottery, or giveaway lure language.",
                )
            )

        impersonation_findings = ImpersonationDetector().analyze(text)
        context_findings = ContextAnalyzer().analyze(text)
        existing_codes = {f.code for f in findings}
        for extra in (*impersonation_findings, *context_findings):
            if extra.code not in existing_codes:
                findings.append(extra)
                existing_codes.add(extra.code)

        return findings
