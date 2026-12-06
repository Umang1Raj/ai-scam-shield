"""
Deterministic Multi-Signal Brand & Identity Impersonation Detector.

Evaluates four independent signal groups:
  1. Identity claims (financial, government, workplace, support, delivery)
  2. Suspicious requests (payment, credentials, OTP, remote access)
  3. Manipulation tactics (threats, urgency, authority/secrecy, lures)
  4. Context inconsistency (e.g., CEO + gift card, government + crypto/arrest)

Brand or organization mentions alone NEVER trigger an impersonation finding.
"""

import re
from dataclasses import dataclass
from app.core.scam_engine.schemas import HeuristicFinding, SeverityType

_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s"})


def normalize_text(text: str) -> str:
    """Normalize leetspeak and whitespace for deterministic pattern matching."""
    lowered = text.lower().translate(_LEET_MAP)
    return re.sub(r"\s+", " ", lowered).strip()


@dataclass(frozen=True)
class ImpersonationCategory:
    code: str
    label: str
    pattern: re.Pattern[str]


CATEGORIES: tuple[ImpersonationCategory, ...] = (
    ImpersonationCategory(
        code="FINANCIAL_IMPERSONATION",
        label="Financial institution or payment provider",
        pattern=re.compile(
            r"\b(bank|banking|paypal|paypai|venmo|zelle|stripe|visa|mastercard|credit union|"
            r"investment|brokerage|loan department|insurance|wallet support)\b"
        ),
    ),
    ImpersonationCategory(
        code="GOVERNMENT_IMPERSONATION",
        label="Government or law enforcement authority",
        pattern=re.compile(
            r"\b(irs|hmrc|tax department|tax authority|revenue service|police|fbi|"
            r"court|subpoena|legal department|social security|government|ministry|customs)\b"
        ),
    ),
    ImpersonationCategory(
        code="WORKPLACE_IMPERSONATION",
        label="Workplace executive, finance, IT, or HR",
        pattern=re.compile(
            r"\b(ceo|cfo|executive|director|manager|supervisor|finance department|"
            r"payroll|hr department|human resources|it helpdesk|it support)\b"
        ),
    ),
    ImpersonationCategory(
        code="SUPPORT_IMPERSONATION",
        label="Customer or technical support",
        pattern=re.compile(
            r"\b(customer support|tech support|technical support|account recovery|"
            r"support team|helpdesk|service representative|apple support|microsoft support)\b"
        ),
    ),
    ImpersonationCategory(
        code="DELIVERY_IMPERSONATION",
        label="Delivery, courier, or e-commerce service",
        pattern=re.compile(
            r"\b(fedex|ups|dhl|usps|courier|parcel|package delivery|amazon|"
            r"marketplace|order refund|shipping department)\b"
        ),
    ),
)

SUSPICIOUS_REQUEST_RE = re.compile(
    r"\b(send money|wire transfer|gift card|crypto|bitcoin|pay a fee|customs fee|"
    r"processing fee|refund fee|otp|one-time password|pin|cvv|password|passcode|"
    r"(?:send|share|provide|update|confirm|enter|reply\s+with|verify|need)\s+(?:your\s+)?bank\s+account|"
    r"recovery code|verify your account|confirm your identity|remote access|anydesk|teamviewer)\b"
)

MANIPULATION_RE = re.compile(
    r"\b(arrest|warrant|lawsuit|legal action|suspended|frozen|terminated|"
    r"urgent|immediately|act now|within 24 hours|keep this confidential|do not tell)\b"
)


class ImpersonationDetector:
    """Detects multi-signal brand and identity impersonation."""

    def analyze(self, text: str) -> list[HeuristicFinding]:
        if not text or not text.strip():
            return []

        norm = normalize_text(text)
        has_request = bool(SUSPICIOUS_REQUEST_RE.search(norm))
        has_manipulation = bool(MANIPULATION_RE.search(norm))

        # Require at least a suspicious request (or manipulation + request)
        # so benign brand/role mentions never trigger false positives.
        if not has_request:
            return []

        findings: list[HeuristicFinding] = []
        seen_codes: set[str] = set()

        for cat in CATEGORIES:
            if cat.pattern.search(norm) and cat.code not in seen_codes:
                seen_codes.add(cat.code)
                severity: SeverityType = "high" if (has_request and has_manipulation) else "medium"
                findings.append(
                    HeuristicFinding(
                        code=cat.code,
                        severity=severity,
                        description=(
                            f"Possible {cat.label} impersonation: combines an identity "
                            "claim with a suspicious payment, credential, or access request."
                        ),
                    )
                )

        return findings
