"""
Automatic AI Provider Fallback Router for AI Scam Shield.
"""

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

RETRYABLE_ERRORS = (QuotaExhaustedError, RateLimitError, TemporaryProviderError)
NON_RETRYABLE_ERRORS = (AuthError, InvalidRequestError)


class ProviderRouter:
    """Routes analysis requests to primary provider with controlled fallback."""

    def __init__(
        self,
        primary: AIProvider | None,
        secondary: AIProvider | None,
    ) -> None:
        self.primary = primary
        self.secondary = secondary

    async def analyze(
        self,
        content: str,
        input_type: str,
        heuristic_notes: list[str],
        preferred_provider: str | None = None,
    ) -> tuple[AIAnalysisOutput, str]:
        """Execute AI analysis with automatic fallback on retryable failures."""
        order: list[AIProvider] = []
        if preferred_provider == "meta":
            if self.secondary:
                order.append(self.secondary)
            if self.primary:
                order.append(self.primary)
        else:
            if self.primary:
                order.append(self.primary)
            if self.secondary:
                order.append(self.secondary)

        if not order:
            raise AIProviderError("router", "No AI providers are configured.")

        last_retryable_error: Exception | None = None
        for idx, provider in enumerate(order):
            try:
                result = await provider.analyze(content, input_type, heuristic_notes)
                return result, provider.name
            except NON_RETRYABLE_ERRORS:
                raise
            except RETRYABLE_ERRORS as exc:
                last_retryable_error = exc
                if idx < len(order) - 1:
                    continue
                break

        raise AIProviderError(
            "router",
            f"All configured AI providers failed ({type(last_retryable_error).__name__}).",
        )
