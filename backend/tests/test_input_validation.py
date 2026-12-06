import unittest
from unittest.mock import AsyncMock, MagicMock

from pydantic import ValidationError

from app.api.v1.analyze import analyze_content
from app.core.ai.base import AIAnalysisOutput
from app.core.ai.router import ProviderRouter
from app.core.scam_engine.schemas import AnalyzeRequest
from app.db.models import User
from tests.test_router_and_analyze import StubProvider


class TestAnalyzeRequestValidation(unittest.TestCase):
    def test_rejects_empty_content(self) -> None:
        with self.assertRaises(ValidationError):
            AnalyzeRequest(content="", input_type="message")

    def test_rejects_whitespace_only_content(self) -> None:
        for ws in ("   ", "\t\n  \r\n"):
            with self.assertRaises(ValidationError):
                AnalyzeRequest(content=ws, input_type="message")

    def test_accepts_valid_message_with_surrounding_spaces(self) -> None:
        req = AnalyzeRequest(content="  hello world  ", input_type="message")
        self.assertEqual(req.content, "  hello world  ")

    def test_rejects_content_exceeding_max_length(self) -> None:
        with self.assertRaises(ValidationError):
            AnalyzeRequest(content="a" * 20001, input_type="message")

    def test_rejects_invalid_input_type(self) -> None:
        with self.assertRaises(ValidationError):
            AnalyzeRequest(content="hello", input_type="voice")  # type: ignore[arg-type]

    def test_rejects_invalid_preferred_provider(self) -> None:
        with self.assertRaises(ValidationError):
            AnalyzeRequest(content="hello", preferred_provider="openai")  # type: ignore[arg-type]

    def test_rejects_missing_required_content(self) -> None:
        with self.assertRaises(ValidationError):
            AnalyzeRequest(input_type="message")  # type: ignore[call-arg]

    def test_rejects_non_string_content(self) -> None:
        with self.assertRaises(ValidationError):
            AnalyzeRequest(content=12345, input_type="message")  # type: ignore[arg-type]


class TestMalformedURLHandlingInAnalyze(unittest.IsolatedAsyncioTestCase):
    async def test_malformed_ipv6_and_invalid_port_do_not_crash(self) -> None:
        ai_out = AIAnalysisOutput(
            verdict="safe",
            risk_score=0,
            summary="No AI threat.",
            evidence=[],
            recommended_actions=[],
        )
        for bad_url in ("http://[::1", "http://example.com:99999/login"):
            router = ProviderRouter(primary=StubProvider("gemini", result=ai_out), secondary=None)
            mock_db = MagicMock()
            mock_db.add = MagicMock()
            mock_db.flush = AsyncMock()
            mock_db.commit = AsyncMock()
            res_exec = MagicMock()
            res_exec.scalar_one_or_none.return_value = None
            mock_db.execute = AsyncMock(return_value=res_exec)

            req = AnalyzeRequest(content=bad_url, input_type="url")
            result = await analyze_content(
                request=req,
                current_user=User(id=1, email="u@example.com"),
                db=mock_db,
                ai_router=router,
            )
            self.assertTrue(any(f.code == "INVALID_URL" for f in result.heuristic_findings))
            self.assertNotEqual(result.verdict, "safe")


if __name__ == "__main__":
    unittest.main()
