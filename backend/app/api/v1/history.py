from datetime import datetime
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security.auth import get_current_user
from app.db.models import ScanRecord, User
from app.db.session import get_db

router = APIRouter(tags=["history"])


class ScanHistoryItem(BaseModel):
    id: int
    input_type: str
    verdict: str
    risk_score: int
    provider_used: str
    summary: str
    created_at: datetime


class ScanHistoryResponse(BaseModel):
    items: list[ScanHistoryItem]
    total: int
    limit: int
    offset: int


@router.get("/history", response_model=ScanHistoryResponse)
async def get_scan_history(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> ScanHistoryResponse:
    """Return paginated scan history for the authenticated user, newest first."""
    total_res = await db.execute(
        select(func.count(ScanRecord.id)).where(ScanRecord.user_id == current_user.id)
    )
    total = int(total_res.scalar_one() or 0)

    stmt = (
        select(ScanRecord)
        .where(ScanRecord.user_id == current_user.id)
        .order_by(ScanRecord.created_at.desc(), ScanRecord.id.desc())
        .offset(offset)
        .limit(limit)
    )
    rows = (await db.execute(stmt)).scalars().all()

    items = [
        ScanHistoryItem(
            id=row.id,
            input_type=row.input_type,
            verdict=row.verdict,
            risk_score=row.risk_score,
            provider_used=row.provider_used,
            summary=row.summary,
            created_at=row.created_at,
        )
        for row in rows
    ]
    return ScanHistoryResponse(items=items, total=total, limit=limit, offset=offset)
