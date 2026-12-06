import logging
from fastapi import APIRouter, Depends, HTTPException, Request, status

logger = logging.getLogger("ai_scam_shield.analyze")
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.ai.base import (
    AIAnalysisOutput,
    AIProvider,
    AIProviderError,
    AuthError,
    InvalidRequestError,
)
from app.core.ai.gemini_provider import GeminiProvider
from app.core.ai.meta_provider import MetaProvider
from app.core.ai.router import ProviderRouter
from app.core.risk.engine import RiskAssessmentEngine
from app.core.scam_engine.message_analyzer import MessageHeuristicAnalyzer
from app.core.scam_engine.schemas import (
    AnalyzeRequest,
    HeuristicFinding,
    RedactionSummary,
    ScamAnalysisResult,
)
from app.core.scam_engine.url_analyzer import URLHeuristicAnalyzer
from app.core.security.audit_logger import SecurityAuditLogger
from app.core.security.auth import get_optional_current_user
from app.core.security.rate_limit import SlidingWindowRateLimiter, client_ip_key
from app.core.security.secret_redactor import SecretRedactor
from app.core.security.taint_tracker import TaintTracker, ToolPolicy
from app.core.security.tool_integrity import ToolIntegrityVerifier
from app.db.models import ScanRecord, User
from app.db.session import get_db

router = APIRouter(tags=["analyze"])
_analyze_limiter = SlidingWindowRateLimiter(
    max_requests=get_settings().RATE_LIMIT_ANALYZE_PER_MIN,
    window_seconds=60,
)

_ANALYSIS_SCHEMA_NAME = "ai_scam_analysis"
_ANALYSIS_SCHEMA_DESC = "Structured scam analysis output"
_ANALYSIS_SCHEMA_DICT = AIAnalysisOutput.model_json_schema()

_integrity_verifier = ToolIntegrityVerifier()
_integrity_verifier.pin(_ANALYSIS_SCHEMA_NAME, _ANALYSIS_SCHEMA_DESC, _ANALYSIS_SCHEMA_DICT)


def get_provider_router() -> ProviderRouter:
    """Build ProviderRouter from configured environment settings (disabled in production)."""
    settings = get_settings()
    if settings.ENVIRONMENT.lower() == "production" or not settings.ENABLE_AI_PROVIDERS:
        return ProviderRouter(primary=None, secondary=None)

    primary: AIProvider | None = None
    secondary: AIProvider | None = None

    if settings.GEMINI_API_KEY:
        primary = GeminiProvider(
            api_key=settings.GEMINI_API_KEY,
            model=settings.GEMINI_MODEL,
        )
    if settings.ENABLE_META_FALLBACK and settings.META_API_KEY:
        secondary = MetaProvider(
            api_key=settings.META_API_KEY,
            base_url=settings.META_API_BASE_URL,
            model=settings.META_MODEL,
        )
    return ProviderRouter(primary=primary, secondary=secondary)


@router.post("/analyze", response_model=ScamAnalysisResult)
async def analyze_content(
    request: AnalyzeRequest,
    http_request: Request = None,  # type: ignore[assignment]
    current_user: User | None = Depends(get_optional_current_user),
    db: AsyncSession = Depends(get_db),
    ai_router: ProviderRouter = Depends(get_provider_router),
) -> ScamAnalysisResult:
    """Redact credentials, enforce security boundaries, run heuristics & AI, and audit."""
    user_id = getattr(current_user, "id", None)
    if http_request is not None:
        rate_key = f"analyze:user:{user_id}" if user_id is not None else client_ip_key(http_request, "analyze")
        _analyze_limiter.check(rate_key)
    audit_logger = SecurityAuditLogger()

    # 1. Integrity check on AI output schema boundary
    integrity = _integrity_verifier.verify(
        _ANALYSIS_SCHEMA_NAME, _ANALYSIS_SCHEMA_DESC, _ANALYSIS_SCHEMA_DICT
    )
    if not integrity.verified:
        await audit_logger.persist_event(
            db, "TOOL_INTEGRITY_FAILED", "critical", "BLOCKED", integrity.reason
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Analysis schema integrity check failed.",
        )

    # 2. Taint tracking for untrusted external input
    taint_tracker = TaintTracker(
        policies={"ingest_user_input": ToolPolicy(role="UNTRUSTED_READ", adds_taint="UNTRUSTED_EXTERNAL")}
    )
    taint_tracker.evaluate_tool_call("ingest_user_input")

    # 3. Redact credentials before any external AI call
    redactor = SecretRedactor()
    redaction = redactor.redact(request.content)
    redacted_text = redaction.redacted_text

    if redaction.redaction_count > 0:
        await audit_logger.persist_event(
            db,
            "SECRET_REDACTED",
            "medium",
            "REDACTED",
            f"Redacted {redaction.redaction_count} credential(s) of types: {', '.join(redaction.findings)}",
            user_id=user_id,
        )

    # 4. Deterministic heuristics (strictly offline, never fetches URLs)
    url_analyzer = URLHeuristicAnalyzer()
    msg_analyzer = MessageHeuristicAnalyzer()

    findings: list[HeuristicFinding] = []
    if request.input_type == "url":
        findings.extend(url_analyzer.analyze(redacted_text))
    else:
        findings.extend(msg_analyzer.analyze(redacted_text))
        for extracted_url in msg_analyzer.extract_urls(redacted_text):
            findings.extend(url_analyzer.analyze(extracted_url))

    heuristic_notes = [f"[{f.severity.upper()}] {f.code}: {f.description}" for f in findings]

    # 5. Multi-Provider AI analysis (or API-independent deterministic mode)
    redaction_summary = RedactionSummary(
        redaction_count=redaction.redaction_count,
        detected_types=redaction.findings,
    )
    risk_engine = RiskAssessmentEngine()

    if ai_router.primary is None and ai_router.secondary is None:
        result = risk_engine.assess_deterministic(
            findings=findings,
            redaction=redaction_summary,
        )
    else:
        try:
            ai_output, provider_used = await ai_router.analyze(
                content=redacted_text,
                input_type=request.input_type,
                heuristic_notes=heuristic_notes,
                preferred_provider=request.preferred_provider,
            )
        except AuthError as exc:
            logger.warning("AuthError during analysis: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="AI provider authentication failed.",
            ) from exc
        except InvalidRequestError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="AI provider rejected the analysis request.",
            ) from exc
        except AIProviderError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="AI analysis service is temporarily unavailable.",
            ) from exc

        # 6. Unified Risk Assessment
        result = risk_engine.assess(
            ai_output=ai_output,
            findings=findings,
            redaction=redaction_summary,
            provider_used=provider_used,
        )

    # 7. Persist scan record & sanitized audit event for authenticated users only
    if user_id is not None:
        record = ScanRecord(
            user_id=user_id,
            input_type=request.input_type,
            verdict=result.verdict,
            risk_score=result.risk_score,
            provider_used=result.provider_used,
            summary=result.summary,
            evidence={"items": result.evidence},
        )
        db.add(record)

        await audit_logger.persist_event(
            db,
            "ANALYSIS_COMPLETED",
            "low" if result.verdict == "safe" else "high",
            "ALLOWED",
            f"input_type={request.input_type} verdict={result.verdict} score={result.risk_score} provider={result.provider_used}",
            user_id=user_id,
        )
        await db.commit()

    return result
