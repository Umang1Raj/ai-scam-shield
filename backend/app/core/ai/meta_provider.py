"""
Meta AI (Llama) provider adapter using httpx against the OpenAI-compatible endpoint.
"""

import httpx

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


class MetaProvider(AIProvider):
    """Meta Llama API adapter using httpx AsyncClient."""

    name = "meta"

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://api.llama.com/compat/v1",
        model: str = "Llama-4-Maverick-17B-128E-Instruct-FP8",
        timeout_seconds: float = 20.0,
    ) -> None:
        if not api_key:
            raise AuthError(self.name, "META_API_KEY is not configured.")
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._timeout = timeout_seconds

    def _raise_for_status(self, response: httpx.Response) -> None:
        status = response.status_code
        if status < 400:
            return
        body_lower = response.text.lower()
        if status in (401, 403):
            raise AuthError(self.name, "Authentication failed.")
        if status == 429:
            if "quota" in body_lower or "credit" in body_lower:
                raise QuotaExhaustedError(self.name, "Quota or credits exhausted.")
            raise RateLimitError(self.name, "Rate limit exceeded.")
        if status in (400, 422):
            raise InvalidRequestError(self.name, "Invalid request.")
        if status >= 500:
            raise TemporaryProviderError(self.name, f"Server error ({status}).")
        raise TemporaryProviderError(self.name, f"Unexpected HTTP status ({status}).")

    async def analyze(
        self, content: str, input_type: str, heuristic_notes: list[str]
    ) -> AIAnalysisOutput:
        prompt = build_scam_analysis_prompt(content, input_type, heuristic_notes)
        payload = {
            "model": self._model,
            "messages": [{"role": "user", "content": prompt}],
            "response_format": {"type": "json_object"},
            "temperature": 0.1,
        }
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        url = f"{self._base_url}/chat/completions"

        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                response = await client.post(url, json=payload, headers=headers)
            self._raise_for_status(response)
            data = response.json()
            raw_content = data["choices"][0]["message"]["content"]
            return AIAnalysisOutput.model_validate_json(raw_content)
        except (AuthError, QuotaExhaustedError, RateLimitError, InvalidRequestError, TemporaryProviderError):
            raise
        except httpx.TimeoutException as exc:
            raise TemporaryProviderError(self.name, "Request timed out.") from exc
        except httpx.RequestError as exc:
            raise TemporaryProviderError(self.name, f"Network error: {type(exc).__name__}") from exc
        except (KeyError, IndexError, ValueError, TypeError) as exc:
            raise InvalidRequestError(self.name, "Failed to parse structured output.") from exc
