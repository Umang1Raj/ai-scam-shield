"""
Context-Aware Detection Engine (Phase 7B).

Evaluates messages across four dimensions:
  1. Identity: Who does the sender claim to represent?
  2. Intent: What does the sender want the recipient to do?
  3. Action: Are they requesting money, credentials, codes, or remote access?
  4. Context: Does the requested action conflict with the claimed identity/situation?
"""

import re
from app.core.scam_engine.impersonation_detector import normalize_text
from app.core.scam_engine.schemas import HeuristicFinding

_ADVANCE_FEE_RE = re.compile(
    r"\b(send\s+[0-9.]+\s*(btc|eth|usdt|bitcoin|crypto)|"
    r"guaranteed\s+[0-9]+%\s*(weekly|daily|monthly)?\s*return|"
    r"deposit\s+via\s+crypto)\b"
)

_DELIVERY_CONTEXT_RE = re.compile(r"\b(parcel|package|delivery|dhl|ups|fedex|usps|courier)\b")
_DELIVERY_FEE_RE = re.compile(r"\b(customs fee|redelivery|processing fee|release fee)\b")

_SUPPORT_CONTEXT_RE = re.compile(r"\b(account recovery|support|helpdesk)\b")
_SUPPORT_SECRET_RE = re.compile(r"\b(recovery code|6-digit|remote access|anydesk|teamviewer)\b")
_THREAT_RE = re.compile(r"\b(termination|terminated|suspended|locked|arrest|warrant)\b")


class ContextAnalyzer:
    """Detects context inconsistencies and subtle multi-signal fraud patterns."""

    def analyze(self, text: str) -> list[HeuristicFinding]:
        if not text or not text.strip():
            return []

        norm = normalize_text(text)
        findings: list[HeuristicFinding] = []

        if _ADVANCE_FEE_RE.search(norm):
            findings.append(
                HeuristicFinding(
                    code="ADVANCE_FEE_OR_INVESTMENT_SCAM",
                    severity="high",
                    description=(
                        "Context indicates an advance-fee or guaranteed-return crypto/investment scam."
                    ),
                )
            )

        if _DELIVERY_CONTEXT_RE.search(norm) and _DELIVERY_FEE_RE.search(norm):
            findings.append(
                HeuristicFinding(
                    code="DELIVERY_FEE_CONTEXT_INCONSISTENCY",
                    severity="high",
                    description=(
                        "Delivery notice demands an unexpected customs, redelivery, or processing fee."
                    ),
                )
            )

        if _SUPPORT_CONTEXT_RE.search(norm) and _SUPPORT_SECRET_RE.search(norm) and _THREAT_RE.search(norm):
            findings.append(
                HeuristicFinding(
                    code="SUPPORT_RECOVERY_CONTEXT_INCONSISTENCY",
                    severity="high",
                    description=(
                        "Support claim requests a recovery code or remote access under threat of account loss."
                    ),
                )
            )

        return findings
