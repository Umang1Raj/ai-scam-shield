from functools import lru_cache
from pathlib import Path
from typing import Literal
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    APP_NAME: str = "AI Scam Shield"
    APP_VERSION: str = "0.1.0"
    ENVIRONMENT: str = "development"
    CORS_ORIGINS: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    # PostgreSQL connection string (asyncpg for FastAPI)
    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/ai_scam_shield"

    # AI Provider keys & models (optional dev/testing; disabled in production)
    ENABLE_AI_PROVIDERS: bool = False
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-3.5-flash-lite"
    META_API_KEY: str = ""
    META_API_BASE_URL: str = "https://api.llama.com/compat/v1"
    META_MODEL: str = "Llama-4-Maverick-17B-128E-Instruct-FP8"
    ENABLE_META_FALLBACK: bool = False

    # Authentication & Security (Phase 9)
    JWT_SECRET_KEY: str = "dev-insecure-change-in-production"
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 60
    COOKIE_SECURE: bool = False
    COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"
    RATE_LIMIT_AUTH_PER_MIN: int = 10
    RATE_LIMIT_ANALYZE_PER_MIN: int = 20
    MAX_REQUEST_BYTES: int = 65536

    model_config = SettingsConfigDict(
        env_file=str(ROOT_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()


def validate_production_settings(settings: Settings) -> None:
    """Fail fast if production is started with insecure defaults."""
    if settings.COOKIE_SAMESITE.lower() == "none" and not settings.COOKIE_SECURE:
        raise RuntimeError("COOKIE_SECURE must be True when COOKIE_SAMESITE is 'none'.")
    if settings.ENVIRONMENT.lower() == "production":
        if (
            not settings.JWT_SECRET_KEY
            or settings.JWT_SECRET_KEY == "dev-insecure-change-in-production"
            or len(settings.JWT_SECRET_KEY) < 32
        ):
            raise RuntimeError("Insecure JWT_SECRET_KEY in production environment.")
        if not settings.COOKIE_SECURE:
            raise RuntimeError("COOKIE_SECURE must be True in production environment.")
