from fastapi import APIRouter, HTTPException, status
from app.config import get_settings
from app.db.session import check_db_connection

router = APIRouter(tags=["health"])


@router.get("/health")
async def health_check() -> dict:
    """Return service health and PostgreSQL connectivity status."""
    settings = get_settings()
    db_ok, db_status = await check_db_connection()
    return {
        "status": "ok",
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "database": {
            "connected": db_ok,
            "status": db_status,
        },
    }


@router.get("/ready")
async def readiness_check() -> dict:
    """Return 200 when database is reachable, else 503."""
    db_ok, db_status = await check_db_connection()
    if not db_ok:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database not ready ({db_status}).",
        )
    return {"status": "ready", "database": "connected"}
