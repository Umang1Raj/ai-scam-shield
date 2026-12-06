"""
Google Gemini AI provider adapter using the official google-genai SDK.
"""

import asyncio
import logging
import time
from google import genai
from google.genai.errors import APIError

logger = logging.getLogger("ai_scam_shield.gemini")

from app.core.ai.base import (
    AIAnalysisOutput,
    AIProvider,
    AuthError,
    InvalidRequestError,
    QuotaExhaustedError,
    RateLimitError,
    TemporaryProviderError,
    build_scam_analysis_prompt,
)


class GeminiProvider(AIProvider):
    """Google Gemini adapter with structured JSON output."""

    name = "gemini"

    def __init__(
        self,
        api_key: str,
        model: str = "gemini-3.5-flash-lite",
        poll_interval_seconds: float = 0.5,
        max_poll_seconds: float = 20.0,
        max_retries: int = 1,
    ) -> None:
        if not api_key:
            raise AuthError(self.name, "GEMINI_API_KEY is not configured.")
        self._model = model
        self._poll_interval = poll_interval_seconds
        self._max_poll_seconds = max_poll_seconds
        self._max_retries = max_retries
        self._client = genai.Client(api_key=api_key)

    def _map_api_error(self, exc: APIError) -> Exception:
        status = getattr(exc, "code", None)
        raw_msg = (
            exc.message
            if isinstance(getattr(exc, "message", None), str)
            else str(exc)
        )
        sanitized_msg = raw_msg.replace("\n", " ")[:300]
        logger.warning(
            "AI provider API error: provider=%s status=%s message=%s",
            self.name,
            status,
            sanitized_msg,
        )
        msg = raw_msg.lower()
        if status in (401, 403):
            return AuthError(self.name, "Authentication failed.")
        if status == 429:
            if "quota" in msg or "exhausted" in msg:
                return QuotaExhaustedError(self.name, "Quota exhausted.")
            return RateLimitError(self.name, "Rate limit exceeded.")
        if status in (400, 422):
            return InvalidRequestError(self.name, "Invalid request.")
        if status and status >= 500:
            return TemporaryProviderError(self.name, f"Server error ({status}).")
        return TemporaryProviderError(self.name, "Unexpected provider error.")

    @staticmethod
    def _extract_json_block(raw: str) -> str:
        start = raw.find("{")
        end = raw.rfind("}")
        if start != -1 and end > start:
            return raw[start : end + 1]
        return raw

    @classmethod
    def _extract_text(cls, interaction: object) -> str:
        # 1. Primary field: interaction.output_text
        output_text = getattr(interaction, "output_text", None)
        if isinstance(output_text, str) and output_text.strip():
            return cls._extract_json_block(output_text.strip())

        # 2. Secondary field: interaction.steps
        steps = getattr(interaction, "steps", None) or []
        step_texts: list[str] = []
        for step in steps:
            for attr in ("output_text", "text", "content"):
                val = step.get(attr) if isinstance(step, dict) else getattr(step, attr, None)
                if isinstance(val, str) and val.strip():
                    step_texts.append(val.strip())
                    break
        if step_texts:
            return cls._extract_json_block(step_texts[-1])

        # 3. Compatibility fallback: interaction.outputs
        outputs = getattr(interaction, "outputs", None) or []
        text_parts: list[str] = []
        for out in outputs:
            text = out.get("text") if isinstance(out, dict) else getattr(out, "text", None)
            if isinstance(text, str) and text.strip():
                text_parts.append(text.strip())

        raw = text_parts[-1] if text_parts else ""
        return cls._extract_json_block(raw) if raw else ""

    @staticmethod
    def _log_interaction_shape(interaction: object) -> None:
        fields = sorted(getattr(type(interaction), "model_fields", {}).keys())
        if not fields:
            fields = sorted(k for k in vars(interaction).keys() if not k.startswith("_")) if hasattr(interaction, "__dict__") else []
        outputs = getattr(interaction, "outputs", None) or []
        logger.info(
            "Gemini interaction shape: type=%s status=%s output_count=%d output_types=%s fields=%s",
            type(interaction).__name__,
            getattr(interaction, "status", None),
            len(outputs),
            [type(o).__name__ for o in outputs],
            fields,
        )

    async def _poll_until_terminal(self, interaction: object) -> object:
        deadline = time.monotonic() + self._max_poll_seconds
        current = interaction
        while getattr(current, "status", None) == "in_progress":
            if time.monotonic() >= deadline:
                raise TemporaryProviderError(
                    self.name,
                    f"Interaction polling timed out after {self._max_poll_seconds}s.",
                )
            interaction_id = getattr(current, "id", None)
            if not interaction_id:
                raise TemporaryProviderError(self.name, "In-progress interaction missing id.")
            await asyncio.sleep(self._poll_interval)
            current = await asyncio.to_thread(
                self._client.interactions.get,
                interaction_id,
            )
        return current

    async def analyze(
        self, content: str, input_type: str, heuristic_notes: list[str]
    ) -> AIAnalysisOutput:
        prompt = build_scam_analysis_prompt(content, input_type, heuristic_notes)
        last_temp_err: TemporaryProviderError | None = None

        for attempt in range(self._max_retries + 1):
            try:
                interaction = await asyncio.to_thread(
                    self._client.interactions.create,
                    model=self._model,
                    input=prompt,
                )
                self._log_interaction_shape(interaction)
                interaction = await self._poll_until_terminal(interaction)

                status = getattr(interaction, "status", None)
                if status in ("failed", "cancelled"):
                    raise TemporaryProviderError(self.name, f"Interaction ended with status '{status}'.")
                if status is not None and status != "completed":
                    raise TemporaryProviderError(self.name, f"Unexpected interaction status '{status}'.")

                raw_text = self._extract_text(interaction)
                if not raw_text:
                    outputs = getattr(interaction, "outputs", None) or []
                    logger.warning(
                        "AI provider returned empty text: provider=%s status=%s output_count=%d output_types=%s",
                        self.name,
                        status,
                        len(outputs),
                        [type(o).__name__ for o in outputs],
                    )
                    raise TemporaryProviderError(self.name, "Empty response from provider.")
                return AIAnalysisOutput.model_validate_json(raw_text)
            except TemporaryProviderError as exc:
                last_temp_err = exc
                if attempt < self._max_retries:
                    await asyncio.sleep(0.2)
                    continue
                raise
            except APIError as exc:
                mapped = self._map_api_error(exc)
                if isinstance(mapped, TemporaryProviderError) and attempt < self._max_retries:
                    last_temp_err = mapped
                    await asyncio.sleep(0.2)
                    continue
                raise mapped from exc
            except (ValueError, TypeError) as exc:
                logger.warning(
                    "AI provider structured output parse failure: provider=%s exc_type=%s",
                    self.name,
                    type(exc).__name__,
                )
                raise InvalidRequestError(self.name, "Failed to parse structured output.") from exc
            except Exception as exc:
                logger.warning(
                    "AI provider unexpected failure: provider=%s exc_type=%s",
                    self.name,
                    type(exc).__name__,
                )
                temp_exc = TemporaryProviderError(self.name, f"Request failed: {type(exc).__name__}")
                last_temp_err = temp_exc
                if attempt < self._max_retries:
                    await asyncio.sleep(0.2)
                    continue
                raise temp_exc from exc

        assert last_temp_err is not None
        raise last_temp_err
