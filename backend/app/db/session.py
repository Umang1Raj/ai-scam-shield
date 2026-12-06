from collections.abc import AsyncGenerator
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.config import get_settings

settings = get_settings()


def _build_async_db_url(raw_url: str) -> tuple[str, dict]:
    """Ensure DATABASE_URL uses postgresql+asyncpg:// and translates sslmode for asyncpg."""
    url = raw_url.strip()
    if url.startswith("postgres://"):
        url = "postgresql+asyncpg://" + url[len("postgres://") :]
    elif url.startswith("postgresql://"):
        url = "postgresql+asyncpg://" + url[len("postgresql://") :]
    elif url.startswith("postgresql+psycopg://"):
        url = "postgresql+asyncpg://" + url[len("postgresql+psycopg://") :]
    elif url.startswith("postgresql+psycopg2://"):
        url = "postgresql+asyncpg://" + url[len("postgresql+psycopg2://") :]

    parsed = urlparse(url)
    query = parse_qs(parsed.query)
    connect_args: dict = {}

    if "sslmode" in query:
        sslmode = query.pop("sslmode")[0].lower()
        if sslmode in ("require", "verify-ca", "verify-full"):
            connect_args["ssl"] = "require"
    query.pop("channel_binding", None)

    clean_query = urlencode(query, doseq=True)
    clean_url = urlunparse(parsed._replace(query=clean_query))
    return clean_url, connect_args


_async_url, _connect_args = _build_async_db_url(settings.DATABASE_URL)

engine = create_async_engine(
    _async_url,
    connect_args=_connect_args,
    echo=settings.ENVIRONMENT == "development",
    pool_pre_ping=True,
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    """Base class for SQLAlchemy ORM models."""


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Yield an async database session."""
    async with AsyncSessionLocal() as session:
        yield session


async def check_db_connection() -> tuple[bool, str]:
    """Verify PostgreSQL connectivity without crashing if DB is offline."""
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True, "connected"
    except Exception as exc:
        return False, f"unavailable: {type(exc).__name__}"
