import unittest
from unittest.mock import AsyncMock, MagicMock

from fastapi.testclient import TestClient

from app.api.v1.analyze import _analyze_limiter, analyze_content
from app.core.ai.router import ProviderRouter
from app.core.scam_engine.schemas import AnalyzeRequest
from app.main import app


class TestAnonymousPublicScanning(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        _analyze_limiter.reset()

    async def test_anonymous_text_analysis_succeeds_without_persisting(self) -> None:
        mock_db = MagicMock()
        mock_db.add = MagicMock()
        mock_db.commit = AsyncMock()
        router = ProviderRouter(primary=None, secondary=None)

        req = AnalyzeRequest(
            content="Your UPI account is suspended. Share your OTP immediately.",
            input_type="sms",
        )
        res = await analyze_content(
            request=req,
            http_request=None,
            current_user=None,
            db=mock_db,
            ai_router=router,
        )
        self.assertEqual(res.provider_used, "deterministic-only")
        self.assertIn(res.verdict, ("suspicious", "scam"))
        mock_db.add.assert_not_called()
        mock_db.commit.assert_not_called()

    async def test_anonymous_url_analysis_succeeds_without_persisting(self) -> None:
        mock_db = MagicMock()
        mock_db.add = MagicMock()
        mock_db.commit = AsyncMock()
        router = ProviderRouter(primary=None, secondary=None)

        req = AnalyzeRequest(
            content="http://127.0.0.1:8080/admin",
            input_type="url",
        )
        res = await analyze_content(
            request=req,
            http_request=None,
            current_user=None,
            db=mock_db,
            ai_router=router,
        )
        self.assertEqual(res.provider_used, "deterministic-only")
        self.assertIn(res.verdict, ("suspicious", "scam"))
        mock_db.add.assert_not_called()


class TestProtectedEndpointsRemainAuthenticated(unittest.TestCase):
    def test_history_audit_and_me_require_auth(self) -> None:
        client = TestClient(app)
        for path in ("/api/v1/history", "/api/v1/audit", "/api/v1/auth/me"):
            with self.subTest(path=path):
                resp = client.get(path)
                self.assertEqual(resp.status_code, 401)


if __name__ == "__main__":
    unittest.main()
