import unittest
from unittest.mock import AsyncMock, MagicMock

from app.api.v1.analyze import analyze_content
from app.core.ai.base import (
    AIAnalysisOutput,
    AIProvider,
    AIProviderError,
    AuthError,
    InvalidRequestError,
    QuotaExhaustedError,
    RateLimitError,
    TemporaryProviderError,
)
from app.core.ai.router import ProviderRouter
from app.core.scam_engine.schemas import AnalyzeRequest
from app.db.models import ScanRecord, User


class StubProvider(AIProvider):
    def __init__(self, name: str, result: AIAnalysisOutput | None = None, error: Exception | None = None):
        self.name = name
        self._result = result
        self._error = error
        self.received_content: str | None = None

    async def analyze(self, content: str, input_type: str, heuristic_notes: list[str]) -> AIAnalysisOutput:
        self.received_content = content
        if self._error:
            raise self._error
        assert self._result is not None
        return self._result


SAMPLE_OUTPUT = AIAnalysisOutput(
    verdict="scam",
    risk_score=85,
    summary="Phishing attempt detected.",
    evidence=["Urgent verification request"],
    recommended_actions=["Do not click the link"],
)


class TestProviderRouter(unittest.IsolatedAsyncioTestCase):
    async def test_fallback_on_retryable_errors(self) -> None:
        for err_cls in (QuotaExhaustedError, RateLimitError, TemporaryProviderError):
            primary = StubProvider("gemini", error=err_cls("gemini", "failed"))
            secondary = StubProvider("meta", result=SAMPLE_OUTPUT)
            router = ProviderRouter(primary=primary, secondary=secondary)

            result, used = await router.analyze("test", "message", [])
            self.assertEqual(used, "meta")
            self.assertEqual(result.verdict, "scam")

    async def test_no_fallback_on_auth_or_invalid_request(self) -> None:
        for err_cls in (AuthError, InvalidRequestError):
            primary = StubProvider("gemini", error=err_cls("gemini", "bad"))
            secondary = StubProvider("meta", result=SAMPLE_OUTPUT)
            router = ProviderRouter(primary=primary, secondary=secondary)

            with self.assertRaises(err_cls):
                await router.analyze("test", "message", [])
            self.assertIsNone(secondary.received_content)

    async def test_both_providers_fail_raises_controlled_error(self) -> None:
        primary = StubProvider("gemini", error=RateLimitError("gemini", "429"))
        secondary = StubProvider("meta", error=TemporaryProviderError("meta", "503"))
        router = ProviderRouter(primary=primary, secondary=secondary)

        with self.assertRaises(AIProviderError) as ctx:
            await router.analyze("test", "message", [])
        self.assertIn("All configured AI providers failed", str(ctx.exception))

    async def test_preferred_meta_falls_back_to_gemini_on_retryable_error(self) -> None:
        primary = StubProvider("gemini", result=SAMPLE_OUTPUT)
        secondary = StubProvider("meta", error=RateLimitError("meta", "429"))
        router = ProviderRouter(primary=primary, secondary=secondary)

        result, used = await router.analyze("test", "message", [], preferred_provider="meta")
        self.assertEqual(used, "gemini")
        self.assertEqual(result.verdict, "scam")


class TestAnalyzeEndpoint(unittest.IsolatedAsyncioTestCase):
    async def test_redacts_secrets_and_persists_scan_record(self) -> None:
        primary = StubProvider("gemini", result=SAMPLE_OUTPUT)
        router = ProviderRouter(primary=primary, secondary=None)

        mock_db = MagicMock()
        mock_db.add = MagicMock()
        mock_db.flush = AsyncMock()
        mock_db.commit = AsyncMock()
        mock_exec_res = MagicMock()
        mock_exec_res.scalar_one_or_none.return_value = None
        mock_db.execute = AsyncMock(return_value=mock_exec_res)

        req = AnalyzeRequest(
            content="URGENT: verify your account with sk_live_SECRET123456 at https://xn--pypal-4ve.xyz/login",
            input_type="sms",
        )

        result = await analyze_content(
            request=req,
            current_user=User(id=1, email="u@example.com"),
            db=mock_db,
            ai_router=router,
        )

        # Secret must be redacted before reaching AI provider
        self.assertIsNotNone(primary.received_content)
        self.assertNotIn("sk_live_SECRET123456", primary.received_content or "")
        self.assertEqual(result.redactions.redaction_count, 1)
        self.assertEqual(result.provider_used, "gemini")
        self.assertGreaterEqual(result.risk_score, 85)
        self.assertEqual(result.verdict, "scam")

        # Verify ScanRecord persisted (alongside audit logs)
        added_types = [type(call.args[0]) for call in mock_db.add.call_args_list]
        self.assertIn(ScanRecord, added_types)
        saved_scan = next(
            call.args[0]
            for call in mock_db.add.call_args_list
            if isinstance(call.args[0], ScanRecord)
        )
        self.assertEqual(saved_scan.provider_used, "gemini")
        mock_db.commit.assert_awaited_once()

        # Verify raw secret never appears in SecurityAuditLog.details or API response
        from app.db.models import SecurityAuditLog
        audit_logs = [
            call.args[0]
            for call in mock_db.add.call_args_list
            if isinstance(call.args[0], SecurityAuditLog)
        ]
        self.assertEqual(
            [row.event_type for row in audit_logs],
            ["SECRET_REDACTED", "ANALYSIS_COMPLETED"],
        )
        for log_row in audit_logs:
            self.assertNotIn("sk_live_SECRET123456", log_row.details)
        self.assertNotIn("sk_live_SECRET123456", result.model_dump_json())

    async def test_high_severity_findings_prevent_safe_verdict_when_ai_score_zero(self) -> None:
        zero_ai = AIAnalysisOutput(
            verdict="safe",
            risk_score=0,
            summary="Looks harmless.",
            evidence=[],
            recommended_actions=[],
        )
        primary = StubProvider("gemini", result=zero_ai)
        router = ProviderRouter(primary=primary, secondary=None)
        mock_db = MagicMock()
        mock_db.add = MagicMock()
        mock_db.flush = AsyncMock()
        mock_db.commit = AsyncMock()
        mock_exec_res = MagicMock()
        mock_exec_res.scalar_one_or_none.return_value = None
        mock_db.execute = AsyncMock(return_value=mock_exec_res)

        # 1 high-severity finding (SSRF_INTERNAL_IP) -> must not be "safe"
        req1 = AnalyzeRequest(content="http://127.0.0.1/login", input_type="url")
        res1 = await analyze_content(request=req1, db=mock_db, ai_router=router)
        self.assertGreaterEqual(res1.risk_score, 45)
        self.assertNotEqual(res1.verdict, "safe")

        # 2+ high-severity findings (USERINFO_IN_URL + SSRF_INTERNAL_IP) -> higher floor
        req2 = AnalyzeRequest(content="http://user@127.0.0.1/login", input_type="url")
        res2 = await analyze_content(request=req2, db=mock_db, ai_router=router)
        self.assertGreaterEqual(res2.risk_score, 75)
        self.assertEqual(res2.verdict, "scam")

    async def test_non_http_url_extraction_in_messages(self) -> None:
        from app.core.scam_engine.message_analyzer import MessageHeuristicAnalyzer

        analyzer = MessageHeuristicAnalyzer()
        urls = analyzer.extract_urls("Click javascript:alert(1) or ftp://evil.example/file")
        self.assertIn("javascript:alert(1)", urls)
        self.assertIn("ftp://evil.example/file", urls)

    async def test_http_status_mapping_for_provider_errors(self) -> None:
        from fastapi import HTTPException

        mock_db = MagicMock()
        req = AnalyzeRequest(content="hello", input_type="message")
        cases = [
            (AuthError("gemini", "bad key"), 502),
            (InvalidRequestError("gemini", "bad req"), 400),
            (RateLimitError("gemini", "429"), 503),
        ]
        for err, expected_status in cases:
            router = ProviderRouter(primary=StubProvider("gemini", error=err), secondary=None)
            with self.assertRaises(HTTPException) as ctx:
                await analyze_content(request=req, db=mock_db, ai_router=router)
            self.assertEqual(ctx.exception.status_code, expected_status)

    def test_meta_fallback_disabled_by_default(self) -> None:
        from unittest.mock import patch
        from app.api.v1.analyze import get_provider_router
        from app.config import Settings

        s_off = Settings(
            ENABLE_AI_PROVIDERS=True,
            GEMINI_API_KEY="g-key",
            META_API_KEY="m-key",
            ENABLE_META_FALLBACK=False,
        )
        with patch("app.api.v1.analyze.get_settings", return_value=s_off):
            r_off = get_provider_router()
            self.assertIsNotNone(r_off.primary)
            self.assertIsNone(r_off.secondary)

        s_on = Settings(
            ENABLE_AI_PROVIDERS=True,
            GEMINI_API_KEY="g-key",
            META_API_KEY="m-key",
            ENABLE_META_FALLBACK=True,
        )
        with patch("app.api.v1.analyze.get_settings", return_value=s_on):
            r_on = get_provider_router()
            self.assertIsNotNone(r_on.primary)
            self.assertIsNotNone(r_on.secondary)

        s_prod = Settings(
            ENVIRONMENT="production",
            ENABLE_AI_PROVIDERS=True,
            GEMINI_API_KEY="g-key",
            JWT_SECRET_KEY="x" * 40,
            COOKIE_SECURE=True,
        )
        with patch("app.api.v1.analyze.get_settings", return_value=s_prod):
            r_prod = get_provider_router()
            self.assertIsNone(r_prod.primary)
            self.assertIsNone(r_prod.secondary)

    async def test_deterministic_only_when_no_ai_provider_configured(self) -> None:
        router = ProviderRouter(primary=None, secondary=None)
        mock_db = MagicMock()
        mock_db.add = MagicMock()
        mock_db.flush = AsyncMock()
        mock_db.commit = AsyncMock()
        res_exec = MagicMock()
        res_exec.scalar_one_or_none.return_value = None
        mock_db.execute = AsyncMock(return_value=res_exec)

        req = AnalyzeRequest(
            content="URGENT: PayPal suspended! Send OTP to http://127.0.0.1/login",
            input_type="sms",
        )
        result = await analyze_content(
            request=req,
            current_user=User(id=1, email="u@example.com"),
            db=mock_db,
            ai_router=router,
        )
        self.assertEqual(result.provider_used, "deterministic-only")
        self.assertEqual(result.verdict, "scam")
        self.assertGreaterEqual(result.risk_score, 75)
        self.assertTrue(len(result.evidence) >= 1)
        self.assertTrue(len(result.recommended_actions) >= 1)


if __name__ == "__main__":
    unittest.main()
