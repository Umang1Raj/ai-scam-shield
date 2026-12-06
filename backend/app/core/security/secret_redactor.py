"""
Independent SecretRedactor module for AI Scam Shield.
Adapted from AegisVEX's TaintFirewall._scan_secrets / SECRET_PATTERNS,
extended to redact credentials before external AI calls or logging.
"""

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class SecretPattern:
    label: str
    pattern: re.Pattern[str]


DEFAULT_SECRET_PATTERNS: list[SecretPattern] = [
    SecretPattern("API Secret Key", re.compile(r"sk_live_[A-Za-z0-9_]+")),
    SecretPattern("Stripe Test Key", re.compile(r"sk_test_[A-Za-z0-9_]+")),
    SecretPattern("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    SecretPattern("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    SecretPattern("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    SecretPattern("Bearer Token", re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)),
    SecretPattern("JWT Token", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    SecretPattern(
        "PEM Private Key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
        ),
    ),
    SecretPattern(
        "Password Assignment",
        re.compile(r"(?i)(password|passwd|pwd|secret|api_key|token)\s*[:=]\s*['\"]?([^\s'\"]{4,})['\"]?"),
    ),
]


@dataclass
class RedactionResult:
    redacted_text: str
    findings: list[str] = field(default_factory=list)
    redaction_count: int = 0


class SecretRedactor:
    """Detects and redacts sensitive credentials from untrusted text."""

    def __init__(self, patterns: list[SecretPattern] | None = None) -> None:
        self.patterns = patterns or DEFAULT_SECRET_PATTERNS

    @staticmethod
    def _mask_value(value: str) -> str:
        return "[REDACTED]"

    def redact(self, text: str) -> RedactionResult:
        """Scan text and replace any detected credentials with safe placeholders."""
        if not text:
            return RedactionResult(redacted_text=text)

        redacted = text
        findings: list[str] = []
        count = 0

        for entry in self.patterns:
            def _replacer(match: re.Match[str], label: str = entry.label) -> str:
                nonlocal count
                count += 1
                findings.append(label)
                if label == "Password Assignment" and match.lastindex and match.lastindex >= 2:
                    key_name = match.group(1)
                    return f"{key_name}=[REDACTED]"
                return self._mask_value(match.group(0))

            redacted = entry.pattern.sub(_replacer, redacted)

        return RedactionResult(
            redacted_text=redacted,
            findings=list(dict.fromkeys(findings)),
            redaction_count=count,
        )
