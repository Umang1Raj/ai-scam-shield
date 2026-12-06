import json
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import httpx

from app.core.ai.base import (
    AIAnalysisOutput,
    AuthError,
    InvalidRequestError,
    QuotaExhaustedError,
    RateLimitError,
    TemporaryProviderError,
)
from app.core.ai.gemini_provider import GeminiProvider
from app.core.ai.meta_provider import MetaProvider


SAMPLE_JSON = json.dumps(
    {
        "verdict": "scam",
        "risk_score": 92,
        "summary": "Urgent credential harvesting attempt.",
        "evidence": ["Requests OTP", "Suspicious domain"],
        "recommended_actions": ["Do not click the link", "Block sender"],
    }
)


class TestGeminiProvider(unittest.IsolatedAsyncioTestCase):
    def test_missing_api_key_raises_auth_error(self) -> None:
        with self.assertRaises(AuthError):
            GeminiProvider(api_key="")

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_analyze_success(self, mock_client_cls: MagicMock) -> None:
        mock_interaction = MagicMock()
        mock_interaction.status = "completed"
        mock_interaction.output_text = SAMPLE_JSON
        mock_interaction.steps = []
        mock_interaction.outputs = []
        mock_client_cls.return_value.interactions.create.return_value = mock_interaction

        provider = GeminiProvider(api_key="test-key")
        result = await provider.analyze("Verify account now", "sms", ["SUSPICIOUS_TLD"])

        self.assertIsInstance(result, AIAnalysisOutput)
        self.assertEqual(result.verdict, "scam")
        self.assertEqual(result.risk_score, 92)

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_extracts_text_from_steps_when_output_text_empty(self, mock_client_cls: MagicMock) -> None:
        mock_interaction = MagicMock()
        mock_interaction.status = "completed"
        mock_interaction.output_text = ""
        mock_interaction.steps = [MagicMock(output_text="", text=SAMPLE_JSON)]
        mock_interaction.outputs = []
        mock_client_cls.return_value.interactions.create.return_value = mock_interaction

        provider = GeminiProvider(api_key="test-key")
        result = await provider.analyze("Verify account now", "sms", [])
        self.assertEqual(result.verdict, "scam")

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_outputs_compatibility_fallback(self, mock_client_cls: MagicMock) -> None:
        mock_interaction = MagicMock()
        mock_interaction.status = "completed"
        mock_interaction.output_text = None
        mock_interaction.steps = []
        mock_interaction.outputs = [MagicMock(text=SAMPLE_JSON)]
        mock_client_cls.return_value.interactions.create.return_value = mock_interaction

        provider = GeminiProvider(api_key="test-key")
        result = await provider.analyze("Verify account now", "sms", [])
        self.assertEqual(result.verdict, "scam")

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_empty_response_raises_temporary_error(self, mock_client_cls: MagicMock) -> None:
        mock_interaction = MagicMock()
        mock_interaction.status = "completed"
        mock_interaction.output_text = ""
        mock_interaction.steps = []
        mock_interaction.outputs = []
        mock_client_cls.return_value.interactions.create.return_value = mock_interaction

        provider = GeminiProvider(api_key="test-key")
        with self.assertRaises(TemporaryProviderError):
            await provider.analyze("Verify account now", "sms", [])

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_invalid_json_raises_invalid_request_error(self, mock_client_cls: MagicMock) -> None:
        mock_interaction = MagicMock()
        mock_interaction.status = "completed"
        mock_interaction.outputs = [MagicMock(text="not-valid-json")]
        mock_client_cls.return_value.interactions.create.return_value = mock_interaction

        provider = GeminiProvider(api_key="test-key")
        with self.assertRaises(InvalidRequestError):
            await provider.analyze("Verify account now", "sms", [])

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_markdown_and_prose_wrapped_json(self, mock_client_cls: MagicMock) -> None:
        provider = GeminiProvider(api_key="test-key")
        for wrapped in (
            f"```json\n{SAMPLE_JSON}\n```",
            f"Here is the analysis:\n{SAMPLE_JSON}\nDone.",
        ):
            mock_interaction = MagicMock()
            mock_interaction.status = "completed"
            mock_interaction.outputs = [MagicMock(text=wrapped)]
            mock_client_cls.return_value.interactions.create.return_value = mock_interaction
            result = await provider.analyze("Verify account now", "sms", [])
            self.assertEqual(result.verdict, "scam")
            self.assertEqual(result.risk_score, 92)

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_unexpected_output_structure_raises_temporary_error(self, mock_client_cls: MagicMock) -> None:
        mock_interaction = MagicMock()
        mock_interaction.status = "completed"
        mock_interaction.outputs = [object()]
        mock_client_cls.return_value.interactions.create.return_value = mock_interaction

        provider = GeminiProvider(api_key="test-key")
        with self.assertRaises(TemporaryProviderError):
            await provider.analyze("Verify account now", "sms", [])

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_in_progress_interaction_polls_until_completed(self, mock_client_cls: MagicMock) -> None:
        pending = MagicMock(id="int-123", status="in_progress", outputs=[])
        completed = MagicMock(id="int-123", status="completed", outputs=[MagicMock(text=SAMPLE_JSON)])
        mock_client_cls.return_value.interactions.create.return_value = pending
        mock_client_cls.return_value.interactions.get.side_effect = [pending, completed]

        provider = GeminiProvider(api_key="test-key", poll_interval_seconds=0.01, max_poll_seconds=1.0)
        result = await provider.analyze("Verify account now", "sms", [])
        self.assertEqual(result.verdict, "scam")
        self.assertEqual(mock_client_cls.return_value.interactions.get.call_count, 2)

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_failed_interaction_raises_temporary_error(self, mock_client_cls: MagicMock) -> None:
        failed = MagicMock(id="int-123", status="failed", outputs=[])
        mock_client_cls.return_value.interactions.create.return_value = failed

        provider = GeminiProvider(api_key="test-key")
        with self.assertRaises(TemporaryProviderError):
            await provider.analyze("Verify account now", "sms", [])

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_polling_timeout_raises_temporary_error(self, mock_client_cls: MagicMock) -> None:
        pending = MagicMock(id="int-123", status="in_progress", outputs=[])
        mock_client_cls.return_value.interactions.create.return_value = pending
        mock_client_cls.return_value.interactions.get.return_value = pending

        provider = GeminiProvider(api_key="test-key", poll_interval_seconds=0.01, max_poll_seconds=0.02)
        with self.assertRaises(TemporaryProviderError):
            await provider.analyze("Verify account now", "sms", [])

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_gemini_timeout_raises_temporary_error(self, mock_client_cls: MagicMock) -> None:
        mock_client_cls.return_value.interactions.create.side_effect = TimeoutError("timed out")
        provider = GeminiProvider(api_key="test-key")
        with self.assertRaises(TemporaryProviderError):
            await provider.analyze("Verify account now", "sms", [])

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_gemini_schema_validation_rejects_bad_fields_scores_and_verdict(
        self, mock_client_cls: MagicMock
    ) -> None:
        provider = GeminiProvider(api_key="test-key")
        bad_payloads = [
            json.dumps({}),  # missing required fields
            json.dumps({"verdict": "safe", "risk_score": -1, "summary": "x"}),
            json.dumps({"verdict": "safe", "risk_score": 150, "summary": "x"}),
            json.dumps({"verdict": "guaranteed_safe", "risk_score": 10, "summary": "x"}),
        ]
        for payload in bad_payloads:
            mock_interaction = MagicMock(status="completed", output_text=payload, steps=[], outputs=[])
            mock_client_cls.return_value.interactions.create.return_value = mock_interaction
            with self.assertRaises(InvalidRequestError):
                await provider.analyze("Verify account now", "sms", [])

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_gemini_retries_once_on_transient_failure_then_succeeds(
        self, mock_client_cls: MagicMock
    ) -> None:
        ok_interaction = MagicMock(status="completed", output_text=SAMPLE_JSON, steps=[], outputs=[])
        mock_client_cls.return_value.interactions.create.side_effect = [
            TimeoutError("transient"),
            ok_interaction,
        ]
        provider = GeminiProvider(api_key="test-key", max_retries=1)
        result = await provider.analyze("Verify account now", "sms", [])
        self.assertEqual(result.verdict, "scam")
        self.assertEqual(mock_client_cls.return_value.interactions.create.call_count, 2)

    @patch("app.core.ai.gemini_provider.genai.Client")
    def test_map_api_error(self, mock_client_cls: MagicMock) -> None:
        provider = GeminiProvider(api_key="test-key")
        cases = [
            (401, "unauthorized", AuthError),
            (403, "forbidden", AuthError),
            (429, "rate limit exceeded", RateLimitError),
            (429, "quota exhausted", QuotaExhaustedError),
            (400, "bad request", InvalidRequestError),
            (503, "unavailable", TemporaryProviderError),
        ]
        for code, msg, expected_exc in cases:
            err = MagicMock()
            err.code = code
            err.__str__ = lambda self, m=msg: m
            mapped = provider._map_api_error(err)
            self.assertIsInstance(mapped, expected_exc)


class TestMetaProvider(unittest.IsolatedAsyncioTestCase):
    def test_missing_api_key_raises_auth_error(self) -> None:
        with self.assertRaises(AuthError):
            MetaProvider(api_key="")

    @patch("app.core.ai.meta_provider.httpx.AsyncClient")
    async def test_analyze_success(self, mock_async_client: MagicMock) -> None:
        mock_response = httpx.Response(
            status_code=200,
            json={"choices": [{"message": {"content": SAMPLE_JSON}}]},
        )
        mock_client = AsyncMock()
        mock_client.post.return_value = mock_response
        mock_async_client.return_value.__aenter__.return_value = mock_client

        provider = MetaProvider(api_key="test-meta-key")
        result = await provider.analyze("Click here to claim prize", "message", [])

        self.assertIsInstance(result, AIAnalysisOutput)
        self.assertEqual(result.verdict, "scam")
        self.assertEqual(result.risk_score, 92)

    @patch("app.core.ai.gemini_provider.genai.Client")
    async def test_empty_response_raises_temporary_error(self, mock_client_cls: MagicMock) -> None:
        mock_response = MagicMock()
        mock_response.text = ""
        mock_client_cls.return_value.models.generate_content.return_value = mock_response

        provider = GeminiProvider(api_key="test-key")
        with self.assertRaises(TemporaryProviderError):
            await provider.analyze("Verify account now", "sms", [])

    @patch("app.core.ai.gemini_provider.genai.Client")
    def test_map_api_error(self, mock_client_cls: MagicMock) -> None:
        provider = GeminiProvider(api_key="test-key")
        cases = [
            (401, "unauthorized", AuthError),
            (403, "forbidden", AuthError),
            (429, "rate limit exceeded", RateLimitError),
            (429, "quota exhausted", QuotaExhaustedError),
            (400, "bad request", InvalidRequestError),
            (503, "unavailable", TemporaryProviderError),
        ]
        for code, msg, expected_exc in cases:
            err = MagicMock()
            err.code = code
            err.__str__ = lambda self, m=msg: m
            mapped = provider._map_api_error(err)
            self.assertIsInstance(mapped, expected_exc)

    @patch("app.core.ai.meta_provider.httpx.AsyncClient")
    async def test_error_mapping(self, mock_async_client: MagicMock) -> None:
        cases = [
            (401, {"error": "unauthorized"}, AuthError),
            (429, {"error": "rate limit exceeded"}, RateLimitError),
            (429, {"error": "quota exhausted"}, QuotaExhaustedError),
            (400, {"error": "bad request"}, InvalidRequestError),
            (503, {"error": "service unavailable"}, TemporaryProviderError),
        ]
        provider = MetaProvider(api_key="test-meta-key")

        for status_code, body, expected_exc in cases:
            mock_client = AsyncMock()
            mock_client.post.return_value = httpx.Response(
                status_code=status_code, json=body
            )
            mock_async_client.return_value.__aenter__.return_value = mock_client

            with self.assertRaises(expected_exc):
                await provider.analyze("test", "message", [])


if __name__ == "__main__":
    unittest.main()
