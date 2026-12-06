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

_JOB_CONTEXT_RE = re.compile(
    r"\b(job|hiring|recruitment|recruiter|part-time|work from home|remote data entry|onboarding|shortlisted)\b"
)
_JOB_FEE_RE = re.compile(
    r"\b(registration fee|onboarding fee|processing fee|training fee|security deposit|deposit\s+(?:rs|inr|\$)?\s*[0-9,]+)\b"
)

_OTP_FORWARD_ACTION_RE = re.compile(r"\b(forward|send me|share|reply with)\b")
_OTP_CODE_RE = re.compile(r"\b(otp|6-digit|six-digit|recovery code|login code|verification code|2fa code)\b")
_NEGATION_GUARD_RE = re.compile(
    r"\b(never share|do not share|don't share|never forward|do not forward|don't forward)\b"
)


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

        if (
            _JOB_CONTEXT_RE.search(norm)
            and _JOB_FEE_RE.search(norm)
            and not re.search(
                r"\b(?:never\s+charge\s+(?:any\s+)?(?:registration\s+fee|fee|deposit)|"
                r"no\s+(?:registration\s+fee|fee|deposit)|"
                r"do\s+not\s+have\s+to\s+pay\s+(?:any\s+)?(?:fee|deposit))\b",
                norm,
                re.IGNORECASE,
            )
        ):
            findings.append(
                HeuristicFinding(
                    code="JOB_ADVANCE_FEE_SCAM",
                    severity="high",
                    description=(
                        "Job or recruitment message requests an upfront registration, onboarding, or processing fee."
                    ),
                )
            )

        if (
            _OTP_FORWARD_ACTION_RE.search(norm)
            and _OTP_CODE_RE.search(norm)
            and not _NEGATION_GUARD_RE.search(norm)
            and not re.search(
                r"\bnever\s+ask\s+(?:you\s+)?to\s+(?:share|forward|give)\b",
                norm,
                re.IGNORECASE,
            )
        ):
            findings.append(
                HeuristicFinding(
                    code="OTP_TAKEOVER_REQUEST",
                    severity="high",
                    description=(
                        "Message asks you to forward or share a verification/OTP code, which can enable account takeover."
                    ),
                )
            )

        return findings
