from typing import Literal
from pydantic import BaseModel, Field, field_validator


InputType = Literal["sms", "email", "url", "message"]
VerdictType = Literal["safe", "suspicious", "scam"]
SeverityType = Literal["low", "medium", "high"]


class AnalyzeRequest(BaseModel):
    """Unified request payload for scam analysis."""

    content: str = Field(..., min_length=1, max_length=20000)
    input_type: InputType = "message"
    preferred_provider: Literal["gemini", "meta"] | None = None

    @field_validator("content")
    @classmethod
    def reject_whitespace_only(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Content must not be empty or whitespace-only.")
        return value


class HeuristicFinding(BaseModel):
    """Deterministic security or scam indicator."""

    code: str
    severity: SeverityType
    description: str


class RedactionSummary(BaseModel):
    """Summary of credentials redacted prior to AI analysis."""

    redaction_count: int = 0
    detected_types: list[str] = Field(default_factory=list)


class ScamAnalysisResult(BaseModel):
    """Unified response schema combining deterministic findings and AI analysis."""

    verdict: VerdictType
    risk_score: int = Field(..., ge=0, le=100)
    summary: str
    evidence: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    heuristic_findings: list[HeuristicFinding] = Field(default_factory=list)
    redactions: RedactionSummary = Field(default_factory=RedactionSummary)
    provider_used: str = "deterministic-only"
